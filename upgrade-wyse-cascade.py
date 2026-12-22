#!/usr/bin/env python3
"""One-time, guarded manager upgrade. Does not restart the service."""
import ast
import base64
import datetime
import hashlib
import ipaddress
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit, parse_qs

PARSER = r'''
def parse_nodes(sources,nets,blocked=()):
    pool={}
    blocked=set(blocked)
    kinds=('vless://','hysteria://','hysteria2://','hy2://')
    forbidden={'dialer-proxy','proxy','interface-name','routing-mark','realm-opts','private-key','certificate','certificate-path','private-key-path'}
    insecure={'insecure','allowinsecure','skip-cert-verify','allow_insecure','skipcertverify','allow-insecure'}
    def false(v): return str(v).strip().lower() in ('','false','0','none')
    def ip_port(host,port):
        ip=ipaddress.IPv4Address(host)
        port=int(port)
        if not ip.is_global or ip.is_multicast or str(ip) in blocked or not 1<=port<=65535: raise ValueError('Filtered endpoint')
        return ip,port
    def add(src,ip,port,raw,proto):
        is_ru=any((k,(int(ip)>>(32-k))<<(32-k)) in nets for k in range(8,33))
        key=('RU-' if is_ru else 'EXT-')+hashlib.sha256(raw.encode()).hexdigest()[:14]
        if key not in pool: pool[key]=dict(raw=raw,ip=str(ip),port=port,proto=proto,sources=[])
        if src not in pool[key]['sources']: pool[key]['sources'].append(src)
    def check_fields(obj):
        if isinstance(obj,dict):
            for k,v in obj.items():
                k=str(k).lower()
                if k in forbidden or (k in insecure and not false(v)): raise ValueError('Unsafe proxy options')
                check_fields(v)
        elif isinstance(obj,list):
            for v in obj: check_fields(v)
    def add_yaml(src,v):
        if not isinstance(v,dict): return
        check_fields(v)
        p={k:val for k,val in v.items() if k!='name'}
        typ=str(p.get('type','')).lower()
        if typ not in ('vless','hysteria','hysteria2'): return
        ip,port=ip_port(p.get('server'),p.get('port'))
        p['type']=typ;p['server']=str(ip);p['port']=port
        if typ=='vless':
            net=str(p.get('network','tcp')).lower()
            if net not in ('tcp','raw','ws','grpc','xhttp','splithttp'): return
            if not p.get('uuid'): return
            reality=p.get('reality-opts')
            if reality:
                if not isinstance(reality,dict) or not reality.get('public-key'): return
                sec='reality'
            elif str(p.get('tls','false')).lower() in ('true','1'): sec='tls'
            else: return
            proto=sec+'/'+net
        elif typ=='hysteria':
            transport=str(p.get('protocol','udp')).lower()
            if transport not in ('udp','wechat-video','faketcp'): return
            proto='hysteria/'+transport
        else: proto='hysteria2/udp'
        raw='wyse-yaml-v1:'+json.dumps(p,ensure_ascii=True,sort_keys=True,separators=(',',':'),allow_nan=False)
        add(src,ip,port,raw,proto)
    def add_uri(src,line):
        raw=line.split('#')[0].strip()
        if len(raw)>8192: return
        u=urlsplit(raw)
        typ=u.scheme.lower()
        if typ not in ('vless','hysteria','hysteria2','hy2'): return
        ip,port=ip_port(u.hostname,u.port if u.port is not None else (443 if typ in ('hysteria2','hy2') else 0))
        q={}
        for k,v in parse_qs(u.query,keep_blank_values=True).items():
            k=k.lower()
            if k in q or len(v)!=1: return
            q[k]=v[0]
        def get(k,d=''): return q.get(k,d).lower()
        if any(not false(q[k]) for k in insecure if k in q): return
        if any(k in forbidden for k in q): return
        if typ=='vless':
            sec,net=get('security'),get('type','tcp')
            if sec not in ('tls','reality') or net not in ('tcp','raw','ws','grpc','xhttp','splithttp'): return
            if sec=='reality' and not get('pbk'): return
            proto=sec+'/'+net
        elif typ=='hysteria':
            transport=get('protocol','udp')
            if transport not in ('udp','wechat-video','faketcp'): return
            proto='hysteria/'+transport
        else:
            if typ=='hy2': raw='hysteria2://'+raw.split('://',1)[1]
            proto='hysteria2/udp'
        add(src,ip,port,raw,proto)
    for src,text in sources.items():
        if not isinstance(text,str) or len(text)>8*1024*1024: continue
        text=text.strip().lstrip('\ufeff')
        if not any(line.strip().lower().startswith(kinds) for line in text.splitlines()):
            if 'proxies:' in text or text.startswith('{'):
                try:
                    import yaml
                    from yaml.events import AliasEvent
                    class NoAliases(yaml.SafeLoader):
                        def compose_node(self,parent,index):
                            if self.check_event(AliasEvent): raise ValueError('YAML aliases not allowed')
                            return super().compose_node(parent,index)
                    obj=yaml.load(text,Loader=NoAliases)
                    if isinstance(obj,dict) and isinstance(obj.get('proxies'),list):
                        for v in obj['proxies']:
                            try: add_yaml(src,v)
                            except (ValueError,TypeError,OverflowError,RecursionError): continue
                        continue
                except (ImportError,ValueError,TypeError,RecursionError): continue
                except Exception: continue
            try: text=base64.urlsafe_b64decode(''.join(text.split())+'===').decode()
            except Exception: continue
        for line in text.splitlines():
            line=line.strip()
            if not line.lower().startswith(kinds): continue
            try: add_uri(src,line)
            except (ValueError,TypeError,OverflowError): continue
    require(len(pool)<=1500,'Слишком много входов. Оставьте до 1500 записей.')
    return pool
'''.strip('\n')

HELPERS = r'''
def _cascade_provider_names(port,providers):
    names=set()
    for provider in providers:
        result=local(port,'providers/proxies/'+provider)
        names.update(n['name'] for n in result['proxies'])
    return names

def _cascade_read_providers(port,timeout=15):
    found={}
    for name in ('INPUTS','INPUTS_YAML'):
        url='http://127.0.0.1:%s/providers/proxies/%s'%(port,name)
        try:
            with build_opener(ProxyHandler({})).open(url,timeout=timeout) as r:
                found[name]=json.load(r)['proxies']
        except Exception as e:
            if name!='INPUTS_YAML' or getattr(e,'code',None)!=404: raise
    return found

def _cascade_read_inputs(port,timeout=15):
    return [n for nodes in _cascade_read_providers(port,timeout).values() for n in nodes]

def _cascade_health_inputs(port,timeout=200):
    from concurrent.futures import ThreadPoolExecutor
    providers=list(_cascade_read_providers(port,min(timeout,15)))
    def run(name):
        url='http://127.0.0.1:%s/providers/proxies/%s/healthcheck'%(port,name)
        with build_opener(ProxyHandler({})).open(url,timeout=timeout) as r: r.read()
    if len(providers)==1:
        run(providers[0]);return
    with ThreadPoolExecutor(max_workers=2) as ex:
        list(ex.map(run,providers))
'''.strip('\n')

PROVIDER_BLOCK = '''    if items:
        uri_items={}; yaml_items=[]
        for k,v in items.items():
            raw=v['raw']
            if raw.startswith('wyse-yaml-v1:'):
                spec=json.loads(raw[len('wyse-yaml-v1:'):]);spec['name']=k;yaml_items.append(spec)
            else: uri_items[k]=v
        providers=[]
        cfg+='proxy-providers:\\n'
        def provider(name,path):
            providers.append(name)
            return ('  '+name+':\\n    type: file\\n    path: ./'+path+'\\n'
                   '    health-check:\\n      enable: '+('true' if batch else 'false')+'\\n'
                   '      url: https://www.gstatic.com/generate_204\\n      interval: 3600\\n'
                   '      timeout: 8000\\n      expected-status: 204\\n      lazy: true\\n')
        if uri_items:
            put(folder/'nodes.txt',''.join(v['raw']+'#'+k+'\\n' for k,v in uri_items.items()))
            cfg+=provider('INPUTS','nodes.txt')
        if yaml_items:
            put(folder/'nodes-yaml.yaml',json.dumps({'proxies':yaml_items},ensure_ascii=True))
            cfg+=provider('INPUTS_YAML' if uri_items else 'INPUTS','nodes-yaml.yaml')
        cfg+='proxy-groups:\\n  - name: ENTRY\\n    type: select\\n    use: ['+', '.join(providers)+']\\n'
'''

FETCH_WRAPPER = r'''
def fetch(url):
    host=urlcheck(url)
    try:
        return _cascade_fetch_direct(url)
    except Exception:
        if host.lower()!='raw.githubusercontent.com': raise
        for port in (17895,17898,17900,17899):
            try:
                return curl(['--noproxy','','--proxy','socks5h://127.0.0.1:'+str(port),'--proto','=https','--max-redirs','0',url],15).decode('utf-8-sig')
            except Exception: continue
        raise
'''.strip('\n')


def require(cond,msg):
    if not cond: raise ValueError(msg)

def find_func(tree,name):
    ns=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name==name]
    require(len(ns)==1,f'Не найден единственный {name}; изменения не внесены')
    return ns[0]

def rewrite_batch_access(src,tree,engine):
    # Only replace the provider calls observed in the supplied manager.
    literal='providers/proxies/INPUTS'
    read_url='http://127.0.0.1:19097/'+literal
    check_url=read_url+'/healthcheck'
    def outside(n): return not engine.lineno<=n.lineno<=engine.end_lineno
    def value(n): return n.value if isinstance(n,ast.Constant) else None
    edits=[]
    def replace(first,last,text): edits.append((first.lineno,first.col_offset,last.end_lineno,last.end_col_offset,text))
    for n in ast.walk(tree):
        if isinstance(n,ast.Subscript) and outside(n) and value(n.slice)=='proxies':
            c=n.value
            if isinstance(c,ast.Call) and isinstance(c.func,ast.Name) and c.func.id=='local' and len(c.args)==2 and value(c.args[1])==literal:
                port=ast.get_source_segment(src,c.args[0]);replace(n,n,'_cascade_read_inputs('+port+',timeout=4)')
        if isinstance(n,ast.FunctionDef) and outside(n) and n.name=='read' and len(n.body)==2:
            a,w=n.body
            if isinstance(a,ast.Assign) and value(a.value)==read_url and isinstance(w,ast.With):
                require('json.load(r)' in (ast.get_source_segment(src,w) or ''),'Неизвестный обработчик read')
                replace(a,w,'return _cascade_read_inputs(19097,timeout=15)')
        if isinstance(n,ast.With) and outside(n) and len(n.items)==1:
            call=n.items[0].context_expr
            if isinstance(call,ast.Call) and isinstance(call.func,ast.Attribute) and call.func.attr=='open' and len(call.args)==1 and value(call.args[0])==check_url:
                timeout=next((ast.get_source_segment(src,k.value) for k in call.keywords if k.arg=='timeout'),None)
                require(timeout is not None and 'r.read()' in (ast.get_source_segment(src,n) or ''),'Неизвестный healthcheck')
                replace(n,n,'_cascade_health_inputs(19097,timeout='+timeout+')')
        if isinstance(n,ast.Try) and outside(n):
            for i,a in enumerate(n.body[:-1]):
                w=n.body[i+1]
                if isinstance(a,ast.Assign) and value(a.value)==check_url and isinstance(w,ast.With) and len(w.items)==1:
                    call=w.items[0].context_expr
                    if isinstance(call,ast.Call) and isinstance(call.func,ast.Attribute) and call.func.attr=='open' and len(call.args)==1 and isinstance(call.args[0],ast.Name) and call.args[0].id=='url':
                        timeout=next((ast.get_source_segment(src,k.value) for k in call.keywords if k.arg=='timeout'),None)
                        require(timeout is not None and 'r.read()' in (ast.get_source_segment(src,w) or ''),'Неизвестный пакетный healthcheck')
                        replace(a,w,'_cascade_health_inputs(19097,timeout='+timeout+')')
    lines=src.splitlines(keepends=True)
    offsets=[0]
    for line in lines: offsets.append(offsets[-1]+len(line))
    def pos(line,col): return offsets[line-1]+len(lines[line-1].encode('utf-8')[:col].decode('utf-8'))
    for l,c,el,ec,t in sorted(edits,reverse=True): src=src[:pos(l,c)]+t+src[pos(el,ec):]
    print('Адаптированы обращения пакетной проверки:',len(edits))
    return src

def transform(src):
    tree=ast.parse(src)
    src=rewrite_batch_access(src,tree,find_func(tree,'_engine_original'))
    tree=ast.parse(src)
    p=find_func(tree,'parse_nodes');e=find_func(tree,'_engine_original');f=find_func(tree,'fetch')
    oldp=ast.get_source_segment(src,p);olde=ast.get_source_segment(src,e);oldf=ast.get_source_segment(src,f)
    require("line.startswith('vless://')" in oldp and "len(pool)<=1500" in oldp,'Парсер отличается от проверенной версии')
    require("providers/proxies/INPUTS" in olde and "'nodes.txt'" in olde,'Движок отличается от проверенной версии')
    # Reject unexpected provider-specific code rather than silently breaking it.
    for n in ast.walk(tree):
        if isinstance(n,ast.Constant) and isinstance(n.value,str) and len(n.value)<1000 and 'INPUTS' in n.value and not e.lineno<=n.lineno<=e.end_lineno:
            raise ValueError('Дополнительная ссылка на INPUTS: строка '+str(n.lineno)+'; нужна проверка')
    raw_refs=[]
    for n in ast.walk(tree):
        if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id in ('urlsplit','urlparse'):
            seg=ast.get_source_segment(src,n) or ''
            if 'raw' in seg and not p.lineno<=n.lineno<=p.end_lineno: raw_refs.append(n.lineno)
    require(not raw_refs,'Дополнительная обработка URI на строках '+str(raw_refs))
    begin=olde.index('    if items:\n')
    finish=olde.index('    if batch: cfg+=',begin)
    newe=olde[:begin]+PROVIDER_BLOCK+olde[finish:]
    needle="names={n['name'] for n in local(ctrl,'providers/proxies/INPUTS')['proxies']}"
    require(newe.count(needle)==1,'Проверка импорта отличается')
    newe=newe.replace(needle,'names=_cascade_provider_names(ctrl,providers)')
    newf=oldf.replace('def fetch(url):','def _cascade_fetch_direct(url):',1)+'\n\n'+FETCH_WRAPPER
    edits=[(p,PARSER),(e,HELPERS+'\n\n'+newe),(f,newf)]
    lines=src.splitlines(keepends=True)
    for n,new in sorted(edits,key=lambda x:x[0].lineno,reverse=True): lines[n.lineno-1:n.end_lineno]=[new+'\n']
    out=''.join(lines)
    cap="len(s['sources'])<16,'До 16 источников'"
    require(out.count(cap)==1,'Лимит источников отличается от проверенной версии')
    out=out.replace(cap,"len(s['sources'])<64,'До 64 источников'",1)
    out=out.replace("'Нет подходящих VLESS'","'Нет подходящих VLESS/Hysteria/Hysteria2'",1)
    compile(out,'manager.py','exec')
    return out

def selftest(src):
    tree=ast.parse(src)
    p=find_func(tree,'parse_nodes')
    ns={'base64':base64,'hashlib':hashlib,'ipaddress':ipaddress,'json':json,'urlsplit':urlsplit,'parse_qs':parse_qs,'require':require}
    exec(compile(ast.Module(body=[p],type_ignores=[]),'test','exec'),ns)
    fn=ns['parse_nodes'];v='vless://00000000-0000-4000-8000-000000000001@8.8.8.8:443?security=tls&type=ws'
    h='hysteria://8.8.4.4:443?auth=sample&protocol=udp';h2='hy2://sample@1.1.1.1:443?sni=example.org'
    mixed='\n'.join([v,h,h2,h2+'#duplicate','hysteria2://sample@127.0.0.1:443','hysteria2://sample@8.8.8.8:443?insecure=1'])
    res=fn({'uri':mixed,'base64':base64.b64encode(mixed.encode()).decode()},set())
    require(len(res)==3,'URI/Base64: тест не пройден')
    require(all(len(x['sources'])==2 for x in res.values()),'Дедуп: тест не пройден')
    require('EXT-'+hashlib.sha256(v.encode()).hexdigest()[:14] in res,'Изменился ключ существующего VLESS')
    y='proxies:\n- name: test\n  type: hysteria2\n  server: 8.8.4.4\n  port: 443\n  password: sample\n  skip-cert-verify: false\n- name: bad\n  type: hysteria2\n  server: 127.0.0.1\n  port: 443\n  password: sample\n'
    yr=fn({'yaml':y},set())
    require(len(yr)==1 and next(iter(yr.values()))['raw'].startswith('wyse-yaml-v1:'),'YAML: тест не пройден')
    print('Тесты URI/Base64/YAML, дедупликации и фильтрации: OK')


def main():
    import argparse
    ap=argparse.ArgumentParser();ap.add_argument('--apply',action='store_true');ap.add_argument('--path',default='/etc/wyse-8101/manager.py');args=ap.parse_args()
    try: import yaml
    except ImportError: raise SystemExit('Нет Python YAML: установите пакет python3-yaml (apk add python3-yaml). Ничего не изменено.')
    path=Path(args.path);src=path.read_text()
    if 'wyse-yaml-v1:' in src: print('Расширение уже установлено.');return
    out=transform(src);selftest(out)
    if not args.apply: print('Проверка успешна; файл не изменён. Для установки --apply.');return
    stamp=datetime.datetime.now().strftime('%Y%m%d-%H%M%S'); backup=path.with_name(path.name+'.multi-protocol-'+stamp)
    require(not backup.exists(),'Резервная копия уже существует')
    shutil.copy2(path,backup)
    fd,tmp=tempfile.mkstemp(prefix='.cascade-upgrade-',dir=path.parent)
    try:
        with os.fdopen(fd,'w') as stream: stream.write(out)
        shutil.copystat(path,tmp);st=path.stat();os.chown(tmp,st.st_uid,st.st_gid)
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
    print('Установлено в файл:',path);print('Резервная копия:',backup);print('Служба НЕ перезапускалась.')
if __name__=='__main__':
    try: main()
    except Exception as e: print('ОШИБКА:',e,file=sys.stderr);sys.exit(1)
