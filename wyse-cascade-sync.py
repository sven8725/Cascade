#!/usr/bin/env python3
"""Pull a public GitHub manifest; add only new sources using local manager API."""
import argparse
import base64
import fcntl
import getpass
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import build_opener, ProxyHandler, Request

ROOT=Path('/etc/wyse-8101')
CONFIG=ROOT/'cascade-sync-auth.json'
RETRY=ROOT/'cascade-sync-retry.json'
MANIFEST='https://raw.githubusercontent.com/sven8725/Cascade/main/subscriptions.json'
API='http://192.168.200.11:8101'
PORTS=(17898,17900,17895,17899)
MAX_SOURCES=64
RETRY_SECONDS=6*3600
EXCLUDED={'ig-allru','kort-mix','kort-sni'}


def say(message): print(message,flush=True)

def atomic_json(path,obj):
    fd,tmp=tempfile.mkstemp(prefix='.'+path.name+'-',dir=path.parent)
    try:
        os.fchmod(fd,0o600)
        with os.fdopen(fd,'w') as stream: json.dump(obj,stream,ensure_ascii=False)
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def read_json(path,default):
    try: return json.loads(path.read_text())
    except (OSError,ValueError): return default

def local_api(auth,path,payload=None):
    headers={'X-Wyse':'1','Origin':API,'Content-Type':'application/json','Cache-Control':'no-cache'}
    if auth.get('username'):
        pair=auth['username']+':'+auth.get('password','')
        headers['Authorization']='Basic '+base64.b64encode(pair.encode('utf-8')).decode('ascii')
    data=None if payload is None else json.dumps(payload).encode('utf-8')
    request=Request(API+path,headers=headers,data=data,method='GET' if data is None else 'POST')
    with build_opener(ProxyHandler({})).open(request,timeout=12) as response:
        body=response.read(12*1024*1024)
        return response.status,body

def status(auth):
    code,body=local_api(auth,'/status')
    obj=json.loads(body)
    if not isinstance(obj,dict) or not isinstance(obj.get('sources'),dict):
        raise ValueError('Неверный формат API /status')
    return obj

def configure():
    auth=read_json(CONFIG,{})
    try: state=status(auth)
    except HTTPError as e:
        if e.code not in (401,403): raise
        username=input('Логин панели 8101 [admin]: ').strip() or 'admin'
        password=getpass.getpass('Пароль панели 8101 (только локально): ')
        auth={'username':username,'password':password}
        state=status(auth)
    atomic_json(CONFIG,auth)
    say('Доступ к API подтверждён; настройка сохранена локально (0600).')
    say('Источников сейчас: '+str(len(state['sources'])))
    return auth

def fetch_manifest():
    for port in (*PORTS,None):
        mode=['--noproxy','*'] if port is None else ['--noproxy','','--proxy','socks5h://127.0.0.1:'+str(port)]
        try:
            data=subprocess.check_output(['curl','-fsS','--proto','=https','--connect-timeout','5','--max-time','15','--max-filesize','1048576',*mode,MANIFEST],stderr=subprocess.DEVNULL,timeout=18)
            if len(data)>1048576: continue
            obj=json.loads(data)
            if obj.get('schema_version')!=1 or not isinstance(obj.get('sources'),list): continue
            say('Список GitHub загружен: '+str(len(obj['sources']))+' источников; '+('напрямую' if port is None else 'порт '+str(port)))
            return obj['sources']
        except (OSError,subprocess.SubprocessError,ValueError,TypeError,AttributeError): continue
    raise RuntimeError('Не удалось получить подтверждённый manifest GitHub; настройки не менялись')

def valid_url(url):
    if not isinstance(url,str) or len(url)>4096: return False
    try:
        u=urlsplit(url)
        return u.scheme=='https' and bool(u.hostname) and not u.username and not u.password and not u.fragment and u.port in (None,443)
    except ValueError: return False

def norm(url):
    if not valid_url(url): return ''
    u=urlsplit(url)
    return 'https://'+u.hostname.lower()+u.path.rstrip('/')+('?' + u.query if u.query else '')

def duplicate(existing,key,urls):
    if any(str(name).casefold()==key.casefold() for name in existing): return True
    normalized={norm(v) for v in existing.values() if isinstance(v,str)}
    return bool(normalized.intersection(norm(u) for u in urls))

def candidate(entry):
    if not isinstance(entry,dict): return None
    key=entry.get('id'); prot=entry.get('protocols',[])
    if not isinstance(key,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,47}',key) or key.lower() in EXCLUDED: return None
    if not isinstance(prot,list) or not {'vless','reality','xhttp','hysteria','hysteria2','hy2'}.intersection(str(x).lower() for x in prot): return None
    urls=[]
    for u in (entry.get('url'),entry.get('uri_url')):
        if valid_url(u) and norm(u) not in [norm(x) for x in urls]: urls.append(u)
    return (key,urls) if urls else None

def result_category(state,previous_logs):
    logs=state.get('logs',[])
    if not isinstance(logs,list): return 'не подтверждено'
    current=[]
    for item in logs[:10]:
        if item in previous_logs: break
        current.append(str(item).lower())
    text=' '.join(current)
    for category,words in (('нет подходящих узлов',('нет подходящих',)),('лимит узлов',('слишком много входов','1500')),('лимит источников',('до 64 источников','до 16 источников')),('ошибка загрузки',('curl','ssl','загруз','публичного ipv4','timeout','timed out')),('ошибка импорта',('ошибка','error','не подтвердил'))):
        if any(word in text for word in words): return category
    return 'не подтверждено'

def is_busy(state): return bool(state.get('busy') or state.get('scan'))

def attempt(auth,key,url,before):
    if is_busy(before): return 'busy',before
    previous_logs=before.get('logs',[])
    if not isinstance(previous_logs,list): previous_logs=[]
    try:
        code,_=local_api(auth,'/action',{'action':'source','key':key,'url':url})
        if code not in (200,202,204): return 'HTTP '+str(code),before
    except HTTPError as e:
        if e.code==409: return 'busy',before
        if e.code in (401,403): raise
        return 'HTTP '+str(e.code),before
    # API is asynchronous: acceptance is not evidence that a source was stored.
    start=time.monotonic();state=before;seen_busy=False
    while time.monotonic()-start<180:
        time.sleep(2)
        state=status(auth)
        if state['sources'].get(key)==url: return 'added',state
        if is_busy(state): seen_busy=True;continue
        if seen_busy or time.monotonic()-start>=8:
            reason=result_category(state,previous_logs)
            return reason,state
    return 'busy',state

def sync(auth,dry_run=False):
    entries=fetch_manifest();state=status(auth);retry=read_json(RETRY,{})
    if not isinstance(retry,dict): retry={}
    say('Менеджер: '+str(len(state['sources']))+' / '+str(MAX_SOURCES)+' источников')
    if is_busy(state) and not dry_run:
        say('Менеджер занят: перенос до следующего запуска');return
    added=0
    for entry in entries:
        value=candidate(entry)
        if value is None: continue
        key,urls=value
        state=status(auth)
        if duplicate(state['sources'],key,urls):
            say(key+': уже добавлен (без замены)');continue
        if len(state['sources'])>=MAX_SOURCES:
            say('Достигнут лимит источников; ничего не удалено');break
        if is_busy(state) and not dry_run:
            say('Менеджер занят; оставшиеся источники отложены');break
        if dry_run:
            say(key+': новый кандидат');continue
        for url in urls:
            token=hashlib.sha256((key+'\n'+url).encode()).hexdigest()
            if float(retry.get(token,0))>time.time(): continue
            result,state=attempt(auth,key,url,state)
            if result=='added':
                retry.pop(token,None)
                count=sum(1 for n in state.get('nodes',{}).values() if isinstance(n,dict) and key in n.get('sources',[])) if isinstance(state.get('nodes'),dict) else 0
                added+=1;say(key+': добавлен; отображено узлов '+str(count)+' (работоспособность ещё не подтверждена)');break
            if result=='busy':
                say(key+': операция не подтверждена или менеджер занят; повтор позже');atomic_json(RETRY,retry);return
            say(key+': '+result+'; повтор не раньше 6 часов')
            retry[token]=time.time()+RETRY_SECONDS
            atomic_json(RETRY,retry)
            if result in ('лимит узлов','лимит источников','не подтверждено'):
                # Не отправляем другую команду при неизвестном состоянии.
                break
        else: continue
    atomic_json(RETRY,{k:v for k,v in retry.items() if isinstance(v,(int,float)) and v>time.time()})
    say('Добавлено в этом запуске: '+str(added)+'. Настройки и маршруты не переключались скриптом.')

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--configure',action='store_true');ap.add_argument('--dry-run',action='store_true');args=ap.parse_args()
    with open('/tmp/wyse-cascade-sync.lock','a') as lock:
        try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError: say('Синхронизация уже запущена');return
        if args.configure: configure();return
        if not CONFIG.exists(): raise RuntimeError('Сначала запустите --configure; пароль вводится только локально')
        sync(read_json(CONFIG,{}),args.dry_run)
if __name__=='__main__':
    try: main()
    except HTTPError as e: say('Ошибка локального API HTTP '+str(e.code));sys.exit(1)
    except Exception as e: say('Ошибка синхронизации: '+type(e).__name__+': '+str(e));sys.exit(1)
