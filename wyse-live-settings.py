#!/usr/bin/env python3
"""Permit policy changes during background scans and re-filter their results at commit."""
import argparse
import ast
import datetime
import os
import shutil
import tempfile
from pathlib import Path

MARK='WYSE_LIVE_SETTINGS_V1'
def once(s,old,new,name):
    if s.count(old)!=1: raise ValueError('Не найдено точное место: '+name)
    return s.replace(old,new,1)

def transform(src):
    if MARK in src: return src
    if 'WYSE_SETTINGS_FEEDBACK_V1' not in src: raise ValueError('Сначала необходимо установить подтверждение сохранения')
    tree=ast.parse(src)
    managers=[c for c in tree.body if isinstance(c,ast.ClassDef) and c.name=='Manager']
    if len(managers)!=1: raise ValueError('Не найден Manager')
    methods={n.name:n for n in managers[0].body if isinstance(n,ast.FunctionDef)}
    lines=src.splitlines(keepends=True)
    edits=[]
    n=methods['_wyse_apply_policy']
    text=''.join(lines[n.lineno-1:n.end_lineno])
    old="""        with self._wyse_proto_lock:
            require(not getattr(self,'scan_kind','') and not getattr(self,'health_busy',False),'Дождитесь окончания проверки входов')
"""
    new="""        # WYSE_LIVE_SETTINGS_V1
        # A background scan may finish later; its results are filtered at commit.
        with self.lock, self._wyse_proto_lock:
"""
    text=once(text,old,new,'сохранение во время проверки')
    edits.append((n.lineno-1,n.end_lineno,text))
    n=methods['update']
    text=''.join(lines[n.lineno-1:n.end_lineno])
    old="""        with self.lock:
            if STOP.is_set(): return
            self._wyse_set_protocol_totals(unfiltered)
            self.pool,self.stats=pool,stats
"""
    new="""        with self.lock, self._wyse_proto_lock:
            if STOP.is_set(): return
            # Rebuild from unfiltered data using the policy CURRENTLY saved,
            # not the selection captured when a long scan began.
            pool=self._wyse_filter_pool(unfiltered)
            stats={k:v for k,v in stats.items() if k in pool}
            self._wyse_set_protocol_totals(unfiltered)
            self.pool,self.stats=pool,stats
            if set(stats)!=set(pool) and hasattr(self,'need'):
                self.need.set()
"""
    text=once(text,old,new,'публикация результатов фоновой проверки')
    edits.append((n.lineno-1,n.end_lineno,text))
    # Serialize the short settings transaction with update's final cache/state commit.
    nodes=[n for n in ast.walk(methods['do']) if isinstance(n,ast.If) and (ast.get_source_segment(src,n.test) or '')=="a=='settings'"]
    if len(nodes)!=1: raise ValueError('Не найден обработчик настроек')
    trys=[n for n in nodes[0].body if isinstance(n,ast.Try) and any(isinstance(c,ast.Call) and isinstance(c.func,ast.Attribute) and c.func.attr=='_wyse_apply_policy' for c in ast.walk(n))]
    if len(trys)!=1: raise ValueError('Не найдено сохранение с подтверждением')
    t=trys[0]
    start=t.body[0].lineno-1
    end=t.body[-1].end_lineno
    original=''.join(lines[start:end])
    indent=' '*t.body[0].col_offset
    if "self.save()" not in original or "self._wyse_apply_policy(" not in original: raise ValueError('Обработчик отличается')
    wrapped=indent+'with self.lock:\n'+''.join('    '+line if line.strip() else line for line in original.splitlines(keepends=True))
    edits.append((start,end,wrapped))
    for start,end,new in sorted(edits,reverse=True): lines[start:end]=[new]
    out=''.join(lines)
    compile(out,'manager.py','exec')
    return out

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--apply',action='store_true')
    parser.add_argument('--path',default='/etc/wyse-8101/manager.py')
    args=parser.parse_args()
    p=Path(args.path)
    src=p.read_text()
    out=transform(src)
    if src==out: print('Сохранение во время проверки уже разрешено');return
    print('Патч проверен: параллельное сохранение и фильтрация результатов')
    if not args.apply: print('Файл не изменён');return
    backup=p.with_name(p.name+'.live-settings-'+datetime.datetime.now().strftime('%Y%m%d-%H%M%S'))
    if backup.exists(): raise ValueError('Резервная копия уже существует')
    shutil.copy2(p,backup)
    fd,tmp=tempfile.mkstemp(prefix='.wyse-live-settings-',dir=p.parent)
    try:
        with os.fdopen(fd,'w') as stream: stream.write(out)
        shutil.copystat(p,tmp)
        st=p.stat();os.chown(tmp,st.st_uid,st.st_gid)
        os.replace(tmp,p)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
    print('Установлено:',p)
    print('Резервная копия:',backup)
    print('Служба не перезапускалась')
if __name__=='__main__':
    try: main()
    except Exception as e: raise SystemExit('ОШИБКА: '+str(e))
