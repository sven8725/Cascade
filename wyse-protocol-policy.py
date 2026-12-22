#!/usr/bin/env python3
"""Add persistent input protocol policy to Wyse. No timer or output changes."""
import argparse
import ast
import datetime
import os
import shutil
import tempfile
from pathlib import Path

MARK='WYSE_PROTOCOL_POLICY_V1'
KINDS=['vless-tls','vless-reality','vless-xhttp','hysteria','hysteria2']
LABELS=['VLESS TLS','VLESS REALITY','VLESS XHTTP','Hysteria','Hysteria2']
HELPER='''    # WYSE_PROTOCOL_POLICY_V1
    def _wyse_protocols(self):
        value=self.s.get('allowed_protocols', ['vless-tls','vless-reality','vless-xhttp','hysteria','hysteria2'])
        return tuple(k for k in ('vless-tls','vless-reality','vless-xhttp','hysteria','hysteria2') if isinstance(value,list) and k in value)

    def _wyse_kind(self,node):
        if node.get('key')=='DIRECT': return 'direct'
        proto=str(node.get('proto','')).lower().split('/')
        if len(proto)!=2: return ''
        sec,net=proto
        if sec in ('tls','reality'):
            if net in ('xhttp','splithttp'): return 'vless-xhttp'
            return 'vless-'+sec
        return sec if sec in ('hysteria','hysteria2') else ''

    def _wyse_filter_pool(self,pool,policy=None):
        allowed=set(self._wyse_protocols() if policy is None else policy)
        return {k:v for k,v in pool.items() if self._wyse_kind(v) in allowed}

    def _wyse_apply_policy(self,value):
        kinds=('vless-tls','vless-reality','vless-xhttp','hysteria','hysteria2')
        require(isinstance(value,list) and all(isinstance(k,str) and k in kinds for k in value),'Неверный список протоколов')
        policy=tuple(k for k in kinds if k in value)
        if policy==self._wyse_protocols(): return
        with self._wyse_proto_lock:
            require(not getattr(self,'scan_kind','') and not getattr(self,'health_busy',False),'Дождитесь окончания проверки входов')
            self._wyse_proto_children=[(p,k) for p,k in self._wyse_proto_children if p.poll() is None]
            allowed=set(policy)|{'direct'}
            require(all(k in allowed for _,k in self._wyse_proto_children),
                    'Отключаемый протокол используется. Остановите каскад или выберите другой вход.')
            specs=[self.live]+[getattr(l,'live',None) for l in getattr(self,'slots',{}).values()]
            require(all(not x or self._wyse_kind(x) in allowed for x in specs),
                    'Отключаемый протокол используется. Остановите каскад или выберите другой вход.')
            full=parse_nodes(self.s['cache'],networks(load(DATA/'ru.json')),self.s['blocked'])
            pool=self._wyse_filter_pool(full,policy)
            self.s['allowed_protocols']=list(policy)
            self.pool=pool
            self.stats={k:v for k,v in self.stats.items() if k in pool}
            self.scan_time=0
            if hasattr(self,'need'): self.need.set()

'''
INIT_OLD="        self.s=load(DATA/'state.json')"
INIT_NEW=INIT_OLD+'''
        self.s.setdefault('allowed_protocols',['vless-tls','vless-reality','vless-xhttp','hysteria','hysteria2'])
        self._wyse_proto_lock=threading.RLock()
        self._wyse_proto_children=[]'''
BUILD_OLD="        return parse_nodes(self.s['cache'],networks(load(DATA/'ru.json')),self.s['blocked'])"
BUILD_NEW="        return self._wyse_filter_pool(parse_nodes(self.s['cache'],networks(load(DATA/'ru.json')),self.s['blocked']))"
PUBLISH_OLD="            refresh=self.s['refresh'],blocked=self.s['blocked'],mode=self.s['mode'],logs=self.logs,last=self.last,"
PUBLISH_NEW=PUBLISH_OLD+"\n            allowed_protocols=list(self._wyse_protocols()),"
START_OLD="""        require(spec['ip'] not in self.s['blocked'],'Вход заблокирован')
        return engine(self.tmp/str(port),port,{} if spec['key']=='DIRECT' else {spec['key']:spec},self.out[spec['target']])"""
START_NEW="""        with self._wyse_proto_lock:
            require(spec['ip'] not in self.s['blocked'],'Вход заблокирован')
            kind=self._wyse_kind(spec)
            require(kind=='direct' or kind in self._wyse_protocols(),'Протокол входа отключён в автоматике')
            p=engine(self.tmp/str(port),port,{} if spec['key']=='DIRECT' else {spec['key']:spec},self.out[spec['target']])
            self._wyse_proto_children=[(x,k) for x,k in self._wyse_proto_children if x.poll() is None]
            self._wyse_proto_children.append((p,kind))
            return p"""
SPEC_OLD="            node=self.pool[key]"
SPEC_NEW=SPEC_OLD+"\n            require(self._wyse_kind(node) in self._wyse_protocols(),'Протокол входа отключён в автоматике')"
UPDATE_OLD="        self.scan_msg='Загрузка провайдера Mihomo'"
UPDATE_NEW="""        base_pool=self._wyse_filter_pool(base_pool)
        pool=self._wyse_filter_pool(pool)
"""+UPDATE_OLD
SETTING_OLD="            s.update(values)"
SETTING_NEW="""            self._wyse_apply_policy(d.get('allowed_protocols',list(self._wyse_protocols())))
"""+SETTING_OLD
# Preserve the existing UI's spacing, typography, and existing checkbox styling.
SECTION='<p class="sub"><strong style="font-size:15px;font-weight:700;color:#f1f5f9;">Срок действия резерва</strong></p>'
CHECKS='''<hr style="border:0;border-top:1px solid #293d51;margin:20px 0">
<div style="margin:14px 0 20px" id="wyseProtocolPolicy">
<p class="sub"><strong style="font-size:15px;font-weight:700;color:#f1f5f9;">Разрешённые протоколы</strong></p>
<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px 18px;max-width:680px">
'''+''.join('<label><input type="checkbox" class="wyse-protocol" value="'+k+'" checked>'+v+'</label>\n' for k,v in zip(KINDS,LABELS))+'''</div>
<p class="sub"><small id="wyseProtocolNote">Для подключений и каскадов используются только отмеченные протоколы.</small></p>
</div>
<hr style="border:0;border-top:1px solid #293d51;margin:20px 0">

'''
JS='''const wyseProtocolInputs=()=>Array.from(document.querySelectorAll('.wyse-protocol'));
let wyseProtocolDirty=false;
let wyseProtocolApplied=null;
function wyseProtocolSelected(){
 return wyseProtocolInputs().filter(el=>el.checked).map(el=>el.value);
}
function wyseProtocolRender(x){
 const inputs=wyseProtocolInputs();
 if(!inputs.length)return;
 const allowed=Array.isArray(x.allowed_protocols)?x.allowed_protocols:inputs.map(el=>el.value);
 wyseProtocolApplied=allowed;
 if(!wyseProtocolDirty){
  inputs.forEach(el=>el.checked=allowed.includes(el.value));
 }
 const equal=JSON.stringify(wyseProtocolSelected())===JSON.stringify(allowed);
 if(equal)wyseProtocolDirty=false;
 const note=document.getElementById('wyseProtocolNote');
 note.textContent=equal?'Для подключений и каскадов используются только отмеченные протоколы.':'Изменения не сохранены. Нажмите «Сохранить настройки».';
 note.style.color=equal?'':'#ffc480';
}
document.addEventListener('change',e=>{
 if(e.target.classList.contains('wyse-protocol')){
  wyseProtocolDirty=true;
  if(wyseProtocolApplied!==null)wyseProtocolRender({allowed_protocols:wyseProtocolApplied});
 }
});
'''
def replace_once(s,old,new,name):
    if s.count(old)!=1: raise ValueError('Не найдено точное место: '+name)
    return s.replace(old,new,1)

def transform(src):
    if MARK in src: return src
    if 'WYSE_GITHUB_REFRESH_V1' not in src or 'wyse-yaml-v1:' not in src:
        raise ValueError('Сначала необходимо установить поддержку протоколов и GitHub')
    tree=ast.parse(src)
    managers=[c for c in tree.body if isinstance(c,ast.ClassDef) and c.name=='Manager']
    if len(managers)!=1: raise ValueError('Не найден Manager')
    manager=managers[0]
    methods={n.name:n for n in manager.body if isinstance(n,ast.FunctionDef)}
    edits=[]
    pairs=[('__init__',INIT_OLD,INIT_NEW),('build',BUILD_OLD,BUILD_NEW),('publish',PUBLISH_OLD,PUBLISH_NEW),
           ('spec',SPEC_OLD,SPEC_NEW),('start',START_OLD,START_NEW),('update',UPDATE_OLD,UPDATE_NEW),('do',SETTING_OLD,SETTING_NEW)]
    lines=src.splitlines(keepends=True)
    for name,old,new in pairs:
        n=methods[name]
        text=''.join(lines[n.lineno-1:n.end_lineno])
        if name=='update' and 'base_cache,base_pool=cache,pool' not in text: raise ValueError('Не найдена защита GitHub')
        text=replace_once(text,old,new,name)
        if name=='build': text=HELPER+text
        edits.append((n.lineno-1,n.end_lineno,text))
    # The HTML is a single string assigned to HTML. Replace within its decoded content.
    assigns=[a for a in tree.body if isinstance(a,ast.Assign) and any(isinstance(v,ast.Name) and v.id=='HTML' for v in a.targets) and isinstance(a.value,ast.Constant) and isinstance(a.value.value,str) and SECTION in a.value.value]
    if len(assigns)!=1: raise ValueError('Не найден единственный HTML с текущей автоматикой')
    a=assigns[0]
    html=a.value.value
    html=replace_once(html,SECTION,CHECKS+SECTION,'блок автоматики')
    html=replace_once(html,'function render(x){',JS+'\nfunction render(x){\n wyseProtocolRender(x);','render интерфейса')
    html=replace_once(html," d.poll_seconds=$('poll_seconds').value;d.download_workers=$('download_workers').value;",
        " d.poll_seconds=$('poll_seconds').value;d.download_workers=$('download_workers').value;\n if(action==='settings')d.allowed_protocols=wyseProtocolSelected();",'сохранение интерфейса')
    edits.append((a.lineno-1,a.end_lineno,'HTML = '+repr(html)+'\n'))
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
    if src==out: print('Галочки протоколов уже установлены');return
    print('Патч проверен: настройки, пул, запуск, обновление GitHub и веб-интерфейс')
    if not args.apply: print('Файл не изменён');return
    backup=p.with_name(p.name+'.protocol-policy-'+datetime.datetime.now().strftime('%Y%m%d-%H%M%S'))
    if backup.exists(): raise ValueError('Резервная копия уже существует')
    shutil.copy2(p,backup)
    fd,tmp=tempfile.mkstemp(prefix='.wyse-proto-',dir=p.parent)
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
