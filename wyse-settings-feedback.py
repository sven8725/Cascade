#!/usr/bin/env python3
"""Show the result of the actual asynchronous settings transaction."""
import argparse
import ast
import datetime
import os
import shutil
import tempfile
from pathlib import Path

MARK='WYSE_SETTINGS_FEEDBACK_V1'
JS='''// WYSE_SETTINGS_FEEDBACK_V1
let wyseSettingsPending=null;
function wyseSettingsMessage(message,ok){
 const el=document.getElementById('wyseSettingsFeedback');
 if(!el)return;
 el.textContent=message;
 el.style.color=ok===true?'#61e5c4':ok===false?'#ffa197':'#ffc480';
}
function wyseSettingsRender(x){
 if(!wyseSettingsPending)return;
 const r=x.settings_result;
 if(r&&r.id===wyseSettingsPending.id){
  wyseSettingsPending=null;
  wyseSettingsMessage(r.ok?'Настройки сохранены ✓':'Не сохранено · '+(r.message||'Ошибка менеджера'),r.ok===true);
 }else if(Date.now()-wyseSettingsPending.started>20000){
  wyseSettingsMessage('Ожидается подтверждение менеджера…',null);
 }
}
'''
def once(s,old,new,name):
    if s.count(old)!=1: raise ValueError('Не найдено точное место: '+name)
    return s.replace(old,new,1)

def transform(src):
    if MARK in src: return src
    if 'WYSE_PROTOCOL_COUNTS_V1' not in src: raise ValueError('Сначала необходимо установить счётчики')
    tree=ast.parse(src)
    mgr=[c for c in tree.body if isinstance(c,ast.ClassDef) and c.name=='Manager']
    if len(mgr)!=1: raise ValueError('Не найден Manager')
    methods={n.name:n for n in mgr[0].body if isinstance(n,ast.FunctionDef)}
    lines=src.splitlines(keepends=True)
    edits=[]
    do=methods['do']
    nodes=[n for n in ast.walk(do) if isinstance(n,ast.If) and (ast.get_source_segment(src,n.test) or '')=="a=='settings'"]
    if len(nodes)!=1: raise ValueError('Не найден обработчик настроек')
    n=nodes[0]
    start=n.body[0].lineno-1
    end=n.body[-1].end_lineno
    body=''.join(lines[start:end])
    if "self._wyse_apply_policy(" not in body or "self.save()" not in body or "Автоматика сохранена" not in body:
        raise ValueError('Обработчик настроек отличается')
    indent=' '*n.body[0].col_offset
    original=''.join('    '+line if line.strip() else line for line in body.splitlines(keepends=True))
    wrapped=indent+"request_id=d.get('settings_request_id','')\n"+indent+"try:\n"+original+indent+"except Exception as ex:\n"+indent+"    if request_id:\n"+indent+"        self._wyse_settings_result=dict(id=request_id,ok=False,message=str(ex)[:180] if type(ex)==ValueError else 'Ошибка сохранения настроек')\n"+indent+"    raise\n"+indent+"else:\n"+indent+"    if request_id:\n"+indent+"        self._wyse_settings_result=dict(id=request_id,ok=True,message='Настройки сохранены')\n"
    edits.append((start,end,wrapped))
    n=methods['publish']
    text=''.join(lines[n.lineno-1:n.end_lineno])
    text=once(text,'            protocol_counts=self._wyse_protocol_counts(),',
              "            protocol_counts=self._wyse_protocol_counts(),\n            settings_result=getattr(self,'_wyse_settings_result',None),", 'публикация результата')
    edits.append((n.lineno-1,n.end_lineno,text))
    # Add the exact validation fix when upgrading an installation that still has the old schema.
    old="                require(type(d)==dict and type(d.get('action'))==str and all(type(v) in (str,bool) for v in d.values()),'schema')"
    if src.count(old)==1:
        idx=next(i for i,l in enumerate(lines) if old in l)
        replacement="""                require(type(d)==dict and type(d.get('action'))==str,'schema')
                for k,v in d.items():
                    if k=='allowed_protocols':
                        require(d['action']=='settings' and type(v)==list and len(v)<=5
                                and all(type(x)==str and x in ('vless-tls','vless-reality','vless-xhttp','hysteria','hysteria2') for x in v)
                                and len(set(v))==len(v),'schema')
                    else:
                        require(type(v) in (str,bool),'schema')
"""
        edits.append((idx,idx+1,replacement))
    elif "if k=='allowed_protocols':" not in src:
        raise ValueError('Схема POST отличается; нужна проверка')
    a=[a for a in tree.body if isinstance(a,ast.Assign) and any(isinstance(v,ast.Name) and v.id=='HTML' for v in a.targets) and isinstance(a.value,ast.Constant) and isinstance(a.value.value,str) and 'wyseProtocolPolicy' in a.value.value]
    if len(a)!=1: raise ValueError('Не найден HTML автоматики')
    a=a[0]
    h=a.value.value
    h=once(h,'<button data-a="settings">Сохранить настройки</button>',
        '<div class="row"><button data-a="settings">Сохранить настройки</button><small id="wyseSettingsFeedback" role="status" aria-live="polite"></small></div>','кнопка')
    h=once(h,'function wyseProtocolRender(x){',JS+'\nfunction wyseProtocolRender(x){\n wyseSettingsRender(x);','обновление результата')
    h=once(h," if(action==='settings')d.allowed_protocols=wyseProtocolSelected();",
        """ if(action==='settings'){
  d.allowed_protocols=wyseProtocolSelected();
  d.settings_request_id=String(Date.now())+'-'+Math.random().toString(36).slice(2);
  wyseSettingsPending={id:d.settings_request_id,started:Date.now()};
  wyseSettingsMessage('Сохранение настроек…',null);
 }""",'отправка запроса')
    needle=" if(!r.ok)alert('Команда не принята · '+r.status);else if(action==='source')$('url').value='';await poll()"
    h=once(h,needle," if(action==='settings'&&!r.ok){wyseSettingsPending=null;wyseSettingsMessage('Команда отклонена · HTTP '+r.status,false);}\n"+needle,'результат HTTP')
    edits.append((a.lineno-1,a.end_lineno,'HTML = '+repr(h)+'\n'))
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
    if src==out: print('Подтверждение сохранения уже установлено');return
    print('Патч проверен: ответ менеджера и сообщение рядом с кнопкой')
    if not args.apply: print('Файл не изменён');return
    backup=p.with_name(p.name+'.settings-feedback-'+datetime.datetime.now().strftime('%Y%m%d-%H%M%S'))
    if backup.exists(): raise ValueError('Резервная копия уже существует')
    shutil.copy2(p,backup)
    fd,tmp=tempfile.mkstemp(prefix='.wyse-feedback-',dir=p.parent)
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
