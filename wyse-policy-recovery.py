#!/usr/bin/env python3
"""Save strict input policy and let the existing lane recovery replace forbidden live entries."""
import argparse
import ast
import datetime
import os
import shutil
import tempfile
from pathlib import Path

MARK='WYSE_POLICY_RECOVERY_V1'
HELPER='''    # WYSE_POLICY_RECOVERY_V1
    def _wyse_enforce_live_policy(self,policy):
        allowed=set(policy)|{'direct'}
        # Stop any started route/trial with a forbidden input before publishing.
        for proc,kind in tuple(self._wyse_proto_children):
            if kind not in allowed and proc.poll() is None:
                end(proc)
        self._wyse_proto_children=[(p,k) for p,k in self._wyse_proto_children if p.poll() is None]
        if self.s.get('mode')!='chain': return
        affected=[]
        for port in _FO_PROFILES:
            lane=self.slots.get(port)
            if not lane or not lane.live or self._wyse_kind(lane.live) in allowed: continue
            # Keep the old descriptor only as a recovery placeholder.
            # start() forbids it, while _ranked_check() can try allowed reserves.
            end(lane.proc)
            lane.proc=None
            lane.generation+=1
            lane.fo_verified=False
            lane.bad=max(2,lane.bad)
            lane.result='Протокол отключён · поиск входа'
            lane._opt_clear()
            affected.append(port)
            lane.wake.set()
        if affected:
            active=getattr(self,'fo_active',None)
            if active in affected:
                self._fo_set(None)
            self.log('Автоматика · отключённые входы остановлены; поиск разрешённых резервов')
            self._fo_choose(force=True)

'''
OLD_GUARD="""            require(all(k in allowed for _,k in self._wyse_proto_children),
                    'Отключаемый протокол используется. Остановите каскад или выберите другой вход.')
            specs=[self.live]+[getattr(l,'live',None) for l in getattr(self,'slots',{}).values()]
            require(all(not x or self._wyse_kind(x) in allowed for x in specs),
                    'Отключаемый протокол используется. Остановите каскад или выберите другой вход.')
"""
def once(s,old,new,name):
    if s.count(old)!=1: raise ValueError('Не найдено точное место: '+name)
    return s.replace(old,new,1)

def transform(src):
    if MARK in src: return src
    if 'WYSE_LIVE_SETTINGS_V1' not in src: raise ValueError('Сначала необходимо установить фоновое сохранение')
    tree=ast.parse(src)
    classes={c.name:c for c in tree.body if isinstance(c,ast.ClassDef)}
    lines=src.splitlines(keepends=True)
    edits=[]
    def change(cls,name,changes,prefix=''):
        ns=[n for n in classes[cls].body if isinstance(n,ast.FunctionDef) and n.name==name]
        if len(ns)!=1: raise ValueError('Не найден '+cls+'.'+name)
        n=ns[0]
        text=''.join(lines[n.lineno-1:n.end_lineno])
        for old,new in changes: text=once(text,old,new,cls+'.'+name)
        edits.append((n.lineno-1,n.end_lineno,prefix+text))
    change('Manager','_wyse_apply_policy',[
        (OLD_GUARD,''),
        ("            if hasattr(self,'need'): self.need.set()",
         "            if hasattr(self,'need'): self.need.set()\n            self._wyse_enforce_live_policy(policy)")
    ],HELPER)
    # Isolated subprocess chain probes use a SimpleNamespace rather than an
    # actual manager. They are never real client-facing routes.
    change('Manager','start',[
        ("        with self._wyse_proto_lock:",
         """        if not hasattr(self,'_wyse_proto_lock'):
            require(port in (17905,18211,18212,18213,18214),'Недопустимый порт изолированной проверки')
            require(spec['ip'] not in self.s['blocked'],'Вход заблокирован')
            return engine(self.tmp/str(port),port,{spec['key']:spec},self.out[spec['target']])
        with self._wyse_proto_lock:""")
    ])
    change('_WyseRealLane','reset',[
        ('        self.proc = m.start(self.live, self.port)',
         """        if m._wyse_kind(self.live) not in m._wyse_protocols():
            self.bad=2
            self.result='Протокол отключён · поиск входа'
            self.fo_verified=False
            self.wake.set()
            return
        self.proc = m.start(self.live, self.port)""")
    ])
    change('_WyseRealLane','_ranked_check',[
        ('            gen, spec = self.generation, self.live',
         '            gen, spec = self.generation, self.live\n            forced_policy=m._wyse_kind(spec) not in m._wyse_protocols()'),
        ("            if not m.s['auto']:\n                self._opt_clear()",
         "            if not m.s['auto'] and not forced_policy:\n                self._opt_clear()"),
        ('            replace = self.bad>=2',
         '            replace = self.bad>=2 or forced_policy'),
        ("                if not self._rr_current(gen,spec) or not m.s['auto']: return\n                key = None",
         "                if not self._rr_current(gen,spec) or (not m.s['auto'] and not forced_policy): return\n                key = None"),
        ("                if not self._rr_current(gen,spec) or not m.s['auto']: return\n                if key not in m.pool: continue",
         "                if not self._rr_current(gen,spec) or (not m.s['auto'] and not forced_policy): return\n                if key not in m.pool: continue"),
        ("                self.live = cand\n                self.bad = 0",
         """                self.live = cand
                if forced_policy:
                    self.fo_verified=True
                    saved=m.s.get('saved')
                    if saved and m._wyse_kind(saved) not in m._wyse_protocols():
                        m.s['saved']=dict(cand,target=m.s['target'],expected=m.s['expected'])
                        m.save()
                self.bad = 0"""),
        ('                m.publish()\n                return\n\n        # All available reserves were tried.',
         '                if forced_policy: m._fo_choose(force=True)\n                else: m.publish()\n                return\n\n        # All available reserves were tried.')
    ])
    change('_WyseFailoverTriple','_fo_good',[
        ('                    and lane.proc and lane.proc.poll() is None',
         "                    and self._wyse_kind(lane.live) in self._wyse_protocols()\n                    and lane.proc and lane.proc.poll() is None")
    ])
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
    if src==out: print('Автоматическое восстановление после смены протоколов уже установлено');return
    print('Патч проверен: остановка запрещённых входов, штатный поиск резервов, проверка выбора выхода')
    if not args.apply: print('Файл не изменён');return
    backup=p.with_name(p.name+'.policy-recovery-'+datetime.datetime.now().strftime('%Y%m%d-%H%M%S'))
    if backup.exists(): raise ValueError('Резервная копия уже существует')
    shutil.copy2(p,backup)
    fd,tmp=tempfile.mkstemp(prefix='.wyse-policy-recovery-',dir=p.parent)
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
