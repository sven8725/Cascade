#!/usr/bin/env python3
"""Attach the GitHub queue to the existing subscription refresh, without a new timer."""
import ast
import argparse
import datetime
import hashlib
import os
import shutil
import tempfile
from pathlib import Path

MARKER = 'WYSE_GITHUB_REFRESH_V1'
HELPER = '''    # WYSE_GITHUB_REFRESH_V1
    def _cascade_stage_github(self, cache, pool, nets):
        import re
        from urllib.parse import urlsplit
        manifest='https://raw.githubusercontent.com/sven8725/Cascade/main/subscriptions.json'
        added={}
        trial_cache=cache.copy()
        excluded={'igallru','kortmix','kortsni'}
        protocols={'vless','reality','xhttp','hysteria','hysteria2','hy2'}
        def name_id(name):
            return re.sub(r'[^a-z0-9]','',str(name).casefold())
        def norm(url):
            try:
                u=urlsplit(url)
                if u.scheme!='https' or not u.hostname or u.username or u.password or u.fragment or u.port not in (None,443): return ''
                host=u.hostname.casefold()
                path=u.path.rstrip('/')
                if host=='github.com':
                    parts=path.strip('/').split('/')
                    if len(parts)>=5 and parts[2] in ('raw','blob'):
                        host='raw.githubusercontent.com'
                        path='/'+'/'.join(parts[:2]+parts[3:])
                if host=='raw.githubusercontent.com':
                    path=path.replace('/refs/heads/','/',1)
                    parts=path.strip('/').split('/')
                    if len(parts)>=4: path='/'+'/'.join([parts[0].casefold(),parts[1].casefold()]+parts[2:])
                return 'https://'+host+path+('?' + u.query if u.query else '')
            except (ValueError,TypeError,AttributeError): return ''
        try:
            self.scan_msg='Проверка новых подписок GitHub'
            raw=fetch(manifest)
            if len(raw)>1024*1024: raise ValueError('Manifest too large')
            obj=json.loads(raw)
            if obj.get('schema_version')!=1 or not isinstance(obj.get('sources'),list): raise ValueError('Invalid manifest')
        except Exception:
            self.log('GitHub · список недоступен; обычное обновление продолжается')
            return cache,pool,added
        names={name_id(k) for k in self.s['sources']}
        urls={norm(u) for u in self.s['sources'].values()}
        retry={k:v for k,v in getattr(self,'_cascade_github_retry',{}).items() if v>time.time()}
        self._cascade_github_retry=retry
        blocked=self.s['blocked']
        attempts=0
        for item in obj['sources']:
            if STOP.is_set() or len(self.s['sources'])+len(added)>=64 or attempts>=4: break
            if not isinstance(item,dict): continue
            key=item.get('id')
            if not isinstance(key,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,47}',key): continue
            nk=name_id(key)
            if nk in names or nk in excluded or nk in retry: continue
            p=item.get('protocols',[])
            if not isinstance(p,list) or not protocols.intersection(str(x).casefold() for x in p): continue
            options=[]
            for u in (item.get('url'),item.get('uri_url')):
                if isinstance(u,str) and len(u)<=4096 and norm(u) and u not in options:
                    options.append(u)
            if not options or any(norm(u) in urls for u in options): continue
            attempts+=1
            self.scan_msg='Новая подписка · '+key
            ok=False
            reason='нет подходящих новых узлов или ошибка загрузки'
            for url in options:
                if STOP.is_set(): break
                try:
                    urlcheck(url)
                    text=fetch(url)
                    nodes=parse_nodes({key:text},nets,blocked)
                    if not nodes or not (set(nodes)-set(pool)): continue
                    proposed={**trial_cache,key:text}
                    combined=parse_nodes(proposed,nets,blocked)
                    if not combined or not (set(combined)-set(pool)): continue
                    trial_cache=proposed
                    pool=combined
                    added[key]=url
                    names.add(nk)
                    urls.update(norm(u) for u in options)
                    ok=True
                    break
                except ValueError as ex:
                    if '1500' in str(ex): reason='лимит 1500 входов'
                except Exception:
                    pass
            if not ok:
                retry[nk]=time.time()+6*3600
                self.log('GitHub · '+key+' отложен: '+reason)
        return trial_cache,pool,added

'''
OLD = '''        pool=parse_nodes(cache,networks(load(DATA/'ru.json')),self.s['blocked'])
        require(pool,'Нет входов после фильтрации')
        self.scan_msg='Загрузка провайдера Mihomo'
        stats=self.batch(pool)
        with self.lock:
            if STOP.is_set(): return
            self.pool,self.stats=pool,stats
            changed=cache!=self.s['cache']
            self.s['cache']=cache
            self.last=now()
            if download and changed: self.save()
            self.log(f'Проверка входов · {sum(bool(v["ms"]) for v in stats.values())} успешных из {len(pool)}')'''
NEW = '''        nets=networks(load(DATA/'ru.json'))
        pool=parse_nodes(cache,nets,self.s['blocked'])
        require(pool,'Нет входов после фильтрации')
        base_cache,base_pool=cache,pool
        github_added={}
        if download and not STOP.is_set():
            try:
                cache,pool,github_added=self._cascade_stage_github(cache,pool,nets)
            except Exception:
                cache,pool=base_cache,base_pool
                github_added={}
                self.log('GitHub · импорт отложен; обычное обновление продолжается')
        self.scan_msg='Загрузка провайдера Mihomo'
        try:
            stats=self.batch(pool)
        except Exception:
            if not github_added or STOP.is_set(): raise
            self.log('GitHub · проверка импорта Mihomo не прошла; повтор без новых источников')
            for name in github_added:
                self._cascade_github_retry[re.sub(r'[^a-z0-9]','',name.casefold())]=time.time()+6*3600
            cache,pool=base_cache,base_pool
            github_added={}
            stats=self.batch(pool)
        with self.lock:
            if STOP.is_set(): return
            self.pool,self.stats=pool,stats
            changed=cache!=self.s['cache'] or bool(github_added)
            self.s['cache']=cache
            self.s['sources'].update(github_added)
            self.last=now()
            if download and changed: self.save()
            for name in github_added:
                self.log('GitHub · '+name+' добавлен; результаты проверки в таблице')
            self.log(f'Проверка входов · {sum(bool(v["ms"]) for v in stats.values())} успешных из {len(pool)}')'''
# Use an explicit local import on the fallback path instead of relying on manager imports.
NEW=NEW.replace("            for name in github_added:\n                self._cascade_github_retry[re.sub", "            import re\n            for name in github_added:\n                self._cascade_github_retry[re.sub")

def transform(src):
    if MARKER in src: return src
    if 'wyse-yaml-v1:' not in src or "len(s['sources'])<64" not in src:
        raise ValueError('Сначала необходимо расширение протоколов и лимита до 64')
    tree=ast.parse(src)
    methods=[n for n in ast.walk(tree) if isinstance(n,ast.FunctionDef) and n.name=='update' and "cache=self.s['cache'].copy()" in (ast.get_source_segment(src,n) or '')]
    if len(methods)!=1: raise ValueError('Не найден единственный базовый update')
    method=methods[0]
    lines=src.splitlines(keepends=True)
    old=''.join(lines[method.lineno-1:method.end_lineno])
    if old.count(OLD)!=1 or method.col_offset!=4: raise ValueError('Базовый update отличается от проверенного')
    new=HELPER+old.replace(OLD,NEW,1)
    lines[method.lineno-1:method.end_lineno]=[new+'\n']
    out=''.join(lines)
    compile(out,'manager.py','exec')
    return out

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--apply',action='store_true')
    ap.add_argument('--path',default='/etc/wyse-8101/manager.py')
    args=ap.parse_args()
    p=Path(args.path)
    src=p.read_text()
    out=transform(src)
    if src==out:
        print('Интеграция GitHub уже установлена');return
    print('Проверено: изменение только базовой функции update, таймеры не изменены')
    if not args.apply:
        print('Проверка OK; файл не изменён');return
    backup=p.with_name(p.name+'.github-refresh-'+datetime.datetime.now().strftime('%Y%m%d-%H%M%S'))
    if backup.exists(): raise ValueError('Резервная копия уже существует')
    shutil.copy2(p,backup)
    fd,tmp=tempfile.mkstemp(prefix='.cascade-refresh-',dir=p.parent)
    try:
        with os.fdopen(fd,'w') as stream: stream.write(out)
        shutil.copystat(p,tmp)
        st=p.stat();os.chown(tmp,st.st_uid,st.st_gid)
        os.replace(tmp,p)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
    print('Установлено:',p)
    print('Резервная копия:',backup)
    print('Служба не перезапускалась')
if __name__=='__main__':
    try: main()
    except Exception as e: raise SystemExit('ОШИБКА: '+str(e))
