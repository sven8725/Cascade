#!/usr/bin/env python3
"""Display available/total input counts alongside existing protocol switches."""
import argparse
import ast
import datetime
import os
import shutil
import tempfile
from pathlib import Path

MARK='WYSE_PROTOCOL_COUNTS_V1'
KINDS=['vless-tls','vless-reality','vless-xhttp','hysteria','hysteria2']
LABELS=['VLESS TLS','VLESS REALITY','VLESS XHTTP','Hysteria','Hysteria2']
HELPER='''    # WYSE_PROTOCOL_COUNTS_V1
    def _wyse_set_protocol_totals(self,pool):
        counts=dict.fromkeys(('vless-tls','vless-reality','vless-xhttp','hysteria','hysteria2'),0)
        for node in pool.values():
            kind=self._wyse_kind(node)
            if kind in counts: counts[kind]+=1
        self._wyse_protocol_totals=counts

    def _wyse_protocol_counts(self):
        kinds=('vless-tls','vless-reality','vless-xhttp','hysteria','hysteria2')
        totals=getattr(self,'_wyse_protocol_totals',{})
        allowed=set(self._wyse_protocols())
        out={k:dict(total=totals.get(k,0),tested=0,available=0 if k in allowed and not totals.get(k,0) else None,enabled=k in allowed) for k in kinds}
        for key,node in self.pool.items():
            kind=self._wyse_kind(node)
            if kind not in allowed or kind not in out: continue
            ms=self.stats.get(key,{}).get('ms')
            if isinstance(ms,(int,float)) and not isinstance(ms,bool) and ms>=0:
                row=out[kind]
                row['tested']+=1
                if row['available'] is None: row['available']=0
                if ms>0: row['available']+=1
        return out

'''
JS='''function wyseProtocolCounts(x){
 const rows=x.protocol_counts;
 if(!rows)return;
 let available=0,total=0,tested=0,enabledTotal=0,measured=false;
 for(const el of wyseProtocolInputs()){
  const row=rows[el.value],counter=document.getElementById('wyse-count-'+el.value);
  if(!row||!counter)continue;
  const n=Number(row.total)||0;
  total+=n;
  if(row.enabled){
   enabledTotal+=n;
   if(row.available!==null&&row.available!==undefined){
    available+=Number(row.available)||0;
    measured=true;
   }
   tested+=Number(row.tested)||0;
  }
  counter.textContent=(row.enabled&&row.available!==null&&row.available!==undefined?row.available:'—')+' / '+n;
  counter.style.color=row.enabled?'#61e5c4':'#a8bdd1';
  counter.title=row.enabled?'Проверено '+row.tested+' из '+n:'Протокол отключён; узлы сохранены в подписках';
 }
 const el=document.getElementById('wyseProtocolTotal');
 if(el){
  el.textContent=(measured||enabledTotal===0?available:'—')+' / '+total;
  el.title='Проверено '+tested+' из '+enabledTotal+' разрешённых входов; всего найдено '+total;
 }
 const status=document.getElementById('wyseProtocolMeasured');
 if(status)status.textContent='Доступно / всего · Проверено '+tested+' из '+enabledTotal+' разрешённых';
}
'''
def replace_once(s,old,new,name):
    if s.count(old)!=1: raise ValueError('Не найдено точное место: '+name)
    return s.replace(old,new,1)

def transform(src):
    if MARK in src: return src
    if 'WYSE_PROTOCOL_POLICY_V1' not in src: raise ValueError('Сначала необходимо установить галочки протоколов')
    tree=ast.parse(src)
    managers=[c for c in tree.body if isinstance(c,ast.ClassDef) and c.name=='Manager']
    if len(managers)!=1: raise ValueError('Не найден Manager')
    methods={n.name:n for n in managers[0].body if isinstance(n,ast.FunctionDef)}
    lines=src.splitlines(keepends=True)
    edits=[]
    pairs={
      'build': [("        return self._wyse_filter_pool(parse_nodes(self.s['cache'],networks(load(DATA/'ru.json')),self.s['blocked']))",
                "        full=parse_nodes(self.s['cache'],networks(load(DATA/'ru.json')),self.s['blocked'])\n        self._wyse_set_protocol_totals(full)\n        return self._wyse_filter_pool(full)")],
      '_wyse_apply_policy': [("            pool=self._wyse_filter_pool(full,policy)",
                              "            self._wyse_set_protocol_totals(full)\n            pool=self._wyse_filter_pool(full,policy)")],
      'update': [("        base_pool=self._wyse_filter_pool(base_pool)\n        pool=self._wyse_filter_pool(pool)",
                   "        unfiltered_base,unfiltered=base_pool,pool\n        base_pool=self._wyse_filter_pool(base_pool)\n        pool=self._wyse_filter_pool(pool)"),
                 ("            cache,pool=base_cache,base_pool\n            github_added={}\n            stats=self.batch(pool)",
                   "            cache,pool=base_cache,base_pool\n            unfiltered=unfiltered_base\n            github_added={}\n            stats=self.batch(pool)"),
                 ("            self.pool,self.stats=pool,stats",
                   "            self._wyse_set_protocol_totals(unfiltered)\n            self.pool,self.stats=pool,stats")],
      'publish': [("            allowed_protocols=list(self._wyse_protocols()),",
                    "            allowed_protocols=list(self._wyse_protocols()),\n            protocol_counts=self._wyse_protocol_counts(),")],
    }
    for name,replacements in pairs.items():
        n=methods[name]
        text=''.join(lines[n.lineno-1:n.end_lineno])
        for old,new in replacements: text=replace_once(text,old,new,name)
        if name=='build': text=HELPER+text
        edits.append((n.lineno-1,n.end_lineno,text))
    assigns=[a for a in tree.body if isinstance(a,ast.Assign) and any(isinstance(v,ast.Name) and v.id=='HTML' for v in a.targets) and isinstance(a.value,ast.Constant) and isinstance(a.value.value,str) and 'wyseProtocolPolicy' in a.value.value]
    if len(assigns)!=1: raise ValueError('Не найден существующий блок протоколов')
    a=assigns[0]
    html=a.value.value
    html=replace_once(html,'grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px 18px;max-width:680px',
                      'grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:10px 20px;max-width:880px','сетка протоколов')
    for k,label in zip(KINDS,LABELS):
        old='<label><input type="checkbox" class="wyse-protocol" value="'+k+'" checked>'+label+'</label>'
        new='<label style="flex-wrap:nowrap"><input type="checkbox" class="wyse-protocol" value="'+k+'" checked><span style="white-space:nowrap">'+label+'</span><span id="wyse-count-'+k+'" style="margin-left:auto;color:#61e5c4;white-space:nowrap;font-variant-numeric:tabular-nums">— / —</span></label>'
        html=replace_once(html,old,new,k)
    html=replace_once(html,'<p class="sub"><small id="wyseProtocolNote">',
                      '<div class="pair" style="max-width:880px;margin-top:12px;padding-top:10px;border-top:1px solid #293d51"><strong>Всего доступно</strong><strong id="wyseProtocolTotal" style="color:#61e5c4;font-variant-numeric:tabular-nums">— / —</strong></div>\n<p class="sub" style="margin:5px 0"><small id="wyseProtocolMeasured">Доступно / всего</small></p>\n<p class="sub"><small id="wyseProtocolNote">','общий счётчик')
    html=replace_once(html,'function wyseProtocolRender(x){', JS+'\nfunction wyseProtocolRender(x){\n wyseProtocolCounts(x);','обновление статистики')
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
    if src==out: print('Счётчики протоколов уже установлены');return
    print('Патч проверен: статистика по протоколам, общий итог, веб-интерфейс')
    if not args.apply: print('Файл не изменён');return
    backup=p.with_name(p.name+'.protocol-counts-'+datetime.datetime.now().strftime('%Y%m%d-%H%M%S'))
    if backup.exists(): raise ValueError('Резервная копия уже существует')
    shutil.copy2(p,backup)
    fd,tmp=tempfile.mkstemp(prefix='.wyse-counts-',dir=p.parent)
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
