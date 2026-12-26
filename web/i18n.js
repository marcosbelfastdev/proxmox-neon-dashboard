/* Idiomas: frases em /api/lang/<código>; números, datas e plurais pelo Intl do navegador. */
const I={lang:'en-US',d:{}};
const t=(k,a={})=>(I.d[k]??k).replace(/\{(\w+)\}/g,(_,x)=>a[x]??'');
const nf=(v,d=1)=>v.toLocaleString(I.lang,{maximumFractionDigits:d});
const pct=(v,d=0,m=0)=>(v/100).toLocaleString(I.lang,{style:'percent',minimumFractionDigits:m,maximumFractionDigits:d});
const unit=(n,u,w='long')=>new Intl.NumberFormat(I.lang,{style:'unit',unit:u,unitDisplay:w,maximumFractionDigits:0}).format(n);
const ago=(n,u,w='long')=>new Intl.RelativeTimeFormat(I.lang,{style:w}).format(-n,u);
const clock=s=>new Date(s*1000).toLocaleTimeString(I.lang);
const errText=j=>t(I.d['err.'+j?.error]?'err.'+j.error:'err.unknown',j||{});
async function setLang(code){
  const get=c=>fetch('api/lang/'+encodeURIComponent(c),{cache:'no-store'}).then(r=>r.ok?r.json():null);
  let d=await get(code); if(!d){code='en-US';d=await get(code)} if(!d)throw Error('lang');
  I.lang=code;I.d=d;localStorage.setItem('idioma',code);document.documentElement.lang=code;
  document.querySelectorAll('[data-t]').forEach(e=>e.textContent=t(e.dataset.t))}
async function langMenu(sel,done){
  const start=async()=>{await setLang(localStorage.getItem('idioma')||'en-US');sel.setAttribute('aria-label',t('login.language'));done()};
  await start();
  const l=await(await fetch('api/langs')).json();
  sel.replaceChildren(...l.map(x=>new Option(x.name,x.code)));sel.value=I.lang;
  sel.onchange=async()=>{localStorage.setItem('idioma',sel.value);await start()}}
