/* Booklet access without a server.
   1. The member's browser makes a private key that never leaves it, and sends the public half in the WhatsApp request.
   2. The advocate opens the approval link, checks the details and enters his approval password. That makes a code for that one request.
   3. The code works once, only in the browser that asked. The PDF is stamped with the member's name and locked with the member's mobile number.
   The password, and the open PDF, must never be put in this public repository. */
window.Booklet=(()=>{
const TT={society:{mr:'सोसायटीचे नियम सोप्या भाषेत',hi:'सोसायटी के नियम सरल भाषा में',en:'Society Rules Made Simple'},
  committee:{mr:'व्यवस्थापकीय समिती मार्गदर्शिका',hi:'प्रबंध समिति मार्गदर्शिका',en:'Managing Committee Handbook'},
  agreement:{mr:'विकास करार: समिती मार्गदर्शिका',hi:'विकास करार: समिति मार्गदर्शिका',en:'Development Agreement: Committee Guide'},
  conveyance:{mr:'मानीव अभिहस्तांतरण: समिती मार्गदर्शिका',hi:'मानित अभिहस्तांतरण: समिति मार्गदर्शिका',en:'Deemed Conveyance: Committee Guide'},
  poshpocket:{mr:'कामाच्या ठिकाणी POSH: पॉकेट मार्गदर्शिका',hi:'कार्यस्थल पर POSH: पॉकेट मार्गदर्शिका',en:'POSH at Work: Pocket Guide'},
  poshbook:{mr:'POSH: संपूर्ण कॉर्पोरेट हँडबुक',hi:'POSH: संपूर्ण कॉर्पोरेट हैंडबुक',en:'POSH: The Complete Corporate Handbook'},
  cm1:{mr:'क्रिमिनल केस मॅन्युअल (मराठी: भाग 1, इंग्रजी: संपूर्ण)',hi:'क्रिमिनल केस मैनुअल (हिंदी: भाग 1, अंग्रेज़ी: संपूर्ण)',en:'The Criminal Case Manual: Complete Edition'}};
const FN={society:'LawMind_Society_Rules',committee:'LawMind_Committee_Handbook',agreement:'LawMind_Development_Agreement',conveyance:'LawMind_Deemed_Conveyance',poshpocket:'LawMind_POSH_Pocket_Guide',poshbook:'LawMind_POSH_Handbook',cm1:'LawMind_Criminal_Case_Manual_Part_1'},LN={mr:'Marathi',hi:'Hindi',en:'English'};
/* one entry for each book in each language; the Marathi ids have no suffix */
const BOOKS={};for(const b in TT)for(const l in LN){const i=l==='mr'?b:b+'-'+l;BOOKS[i]={id:i,lang:l,key:`books/key-${i}.json`,bin:`books/${i}.bin`,file:`${i==='cm1-en'?'LawMind_Criminal_Case_Manual_Complete':FN[b]}_${LN[l]}.pdf`,title:TT[b][l],label:`${TT[b][l]} (${LN[l]})`}}
Object.assign(BOOKS.society,{id:'me',key:'books/key.json',bin:'books/society-rules.bin'});
/* each POSH book and each part of the Criminal Case Manual (cm...) has one key file for its three languages */
for(const i in BOOKS)if(/^(posh|cm)/.test(i))BOOKS[i].key=`books/key-${i.split('-')[0]}.json`;
const ONLY={mr:a=>`फक्त ${a.n}, ${a.s} यांच्यासाठी  |  `,hi:a=>`केवल ${a.n}, ${a.s} के लिए  |  `,en:a=>`Only for ${a.n}, ${a.s}  |  `},NOSH={mr:'शेअर करू नये',hi:'शेयर न करें',en:'Do not share'};
const book=b=>BOOKS[Object.hasOwn(BOOKS,b)?b:'society'];
const S=crypto.subtle,te=new TextEncoder(),td=new TextDecoder(),EC={name:'ECDH',namedCurve:'P-256'};
const b64=u=>{let s='';new Uint8Array(u).forEach(x=>s+=String.fromCharCode(x));return btoa(s).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')};
const un=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
/* links end in Z so that WhatsApp never drops a last - or _ */
const pack=o=>b64(te.encode(JSON.stringify(o)))+'Z',unpack=s=>JSON.parse(td.decode(un(s.slice(0,-1))));
const db=(mode,f)=>new Promise((ok,no)=>{const r=indexedDB.open('lm-booklet',1);r.onupgradeneeded=()=>r.result.createObjectStore('k');r.onerror=()=>no(r.error);
  r.onsuccess=()=>{const t=r.result.transaction('k',mode),q=f(t.objectStore('k'));t.oncomplete=()=>{r.result.close();ok(q.result)};t.onerror=t.onabort=()=>no(t.error)}});
const getKey=b=>db('readonly',s=>s.get(book(b).id)),dropKey=b=>db('readwrite',s=>s.delete(book(b).id));
async function pub(b){let k=await getKey(b);if(!k){const p=await S.generateKey(EC,false,['deriveBits']);k={priv:p.privateKey,pub:b64(await S.exportKey('raw',p.publicKey))};await db('readwrite',s=>s.put(k,book(b).id))}return k.pub}
async function wrapKey(priv,pubRaw,use){const bits=await S.deriveBits({name:'ECDH',public:await S.importKey('raw',pubRaw,EC,false,[])},priv,256);
  const h=await S.importKey('raw',bits,'HKDF',false,['deriveKey']);return S.deriveKey({name:'HKDF',hash:'SHA-256',salt:new Uint8Array(32),info:te.encode('lawmind-booklet')},h,{name:'AES-GCM',length:256},false,[use])}
const pwKey=async(password,salt,use)=>S.deriveKey({name:'PBKDF2',salt,iterations:1000000,hash:'SHA-256'},await S.importKey('raw',te.encode(password.toUpperCase().replace(/[^A-Z0-9]/g,'')),'PBKDF2',false,['deriveKey']),{name:'AES-GCM',length:256},false,[use]);
/* Adding a book: the advocate opens a private setup link and enters his usual approval password. It is checked against an existing book, then locks the new book's key. The result is safe to publish as the key file. */
async function setup(raw,password){
  const j=await(await fetch(BOOKS.society.key,{cache:'no-store'})).json();
  try{await S.decrypt({name:'AES-GCM',iv:un(j.iv)},await pwKey(password,un(j.s),'decrypt'),un(j.c))}catch(e){throw Error('password')}
  const out={};for(const part of raw.split('~')){const [id,k]=part.split('.'),s=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12));
    out[id]={s:b64(s),iv:b64(iv),c:b64(await S.encrypt({name:'AES-GCM',iv},await pwKey(password,s,'encrypt'),un(k)))}}
  return JSON.stringify(out)}
async function approve(req,password){
  const r=await fetch(book(req.b).key,{cache:'no-store'});if(r.status===404)throw Error('setup');const j=await r.json();
  const k=await pwKey(password,un(j.s),'decrypt');
  let ck;try{ck=await S.decrypt({name:'AES-GCM',iv:un(j.iv)},k,un(j.c))}catch(e){throw Error('password')}
  const e=await S.generateKey(EC,false,['deriveBits']),w=await wrapKey(e.privateKey,un(req.p),'encrypt');
  const d=new Date(),dt=[d.getDate(),d.getMonth()+1].map(x=>String(x).padStart(2,'0')).join('/')+'/'+d.getFullYear();
  const c=await S.encrypt({name:'AES-GCM',iv:new Uint8Array(12)},w,te.encode(JSON.stringify({k:b64(ck),n:req.n,m:req.m,s:req.s,d:dt})));
  const E=new Uint8Array(await S.exportKey('raw',e.publicKey)),out=new Uint8Array(E.length+c.byteLength);out.set(E);out.set(new Uint8Array(c),E.length);return b64(out)+'Z'}
function stamp(t,w,h,px,color,bg){const c=document.createElement('canvas');c.width=w;c.height=h;const x=c.getContext('2d');if(bg){x.fillStyle=bg;x.fillRect(0,0,w,h)}
  x.fillStyle=color;x.textAlign='center';x.textBaseline='middle';const f=s=>x.font=`600 ${s}px "Noto Sans Devanagari","Source Sans 3",sans-serif`;let s=px;f(s);while(x.measureText(t).width>w*.96&&s>8)f(--s);x.fillText(t,w/2,h/2);return c.toDataURL('image/png')}
const lib=()=>window.PDFLib?Promise.resolve():new Promise((ok,no)=>{const s=document.createElement('script');s.src='books/pdf-lib.min.js';s.onload=ok;s.onerror=()=>no(Error('net'));document.head.append(s)});
async function open(code){
  code=code.trim();code=code.replace(/^[^]*#book=/,'');code=code.split(/\s/)[0];
  const mine=[];for(const b in BOOKS){const k=await getKey(b);if(k)mine.push([b,k])}if(!mine.length)throw Error('used');
  let a,which;for(const [b,me] of mine)try{const u=un(code.slice(0,-1));a=JSON.parse(td.decode(await S.decrypt({name:'AES-GCM',iv:new Uint8Array(12)},await wrapKey(me.priv,u.slice(0,65),'decrypt'),u.slice(65))));which=b;break}catch(e){}
  if(!a)throw Error('code');const B=book(which);
  let enc;try{const r=await fetch(B.bin);if(!r.ok)throw 0;enc=await r.arrayBuffer();await lib()}catch(e){throw Error('net')}
  const raw=await S.decrypt({name:'AES-GCM',iv:enc.slice(0,12)},await S.importKey('raw',un(a.k),'AES-GCM',false,['decrypt']),enc.slice(12));
  const {PDFDocument,PDFHeader,degrees}=PDFLib,d=await PDFDocument.load(raw),mask='XXXXXX'+a.m.slice(-4);
  const side=await d.embedPng(stamp(`${ONLY[B.lang](a)}${mask}  |  ${a.d}  |  ${NOSH[B.lang]}`,1500,44,30,'#14284b','rgba(255,255,255,.85)'));
  const mid=await d.embedPng(stamp(`${a.n}  ${mask}`,1100,110,78,'rgba(20,40,75,1)'));
  for(const p of d.getPages()){const {width:W,height:H}=p.getSize(),L=H*.86,t=L*44/1500,mw=W*1.05,mh=mw*.1,q=Math.PI/4;
    p.drawImage(mid,{x:W/2-(mw/2)*Math.cos(q)+(mh/2)*Math.sin(q),y:H/2-(mw/2)*Math.sin(q)-(mh/2)*Math.cos(q),width:mw,height:mh,rotate:degrees(45),opacity:.1});
    p.drawImage(side,{x:W-3,y:(H-L)/2,width:L,height:t,rotate:degrees(90)})}
  d.context.trailerInfo.Info=undefined;
  d.context.header=PDFHeader.forVersion(1,7);
  d.encrypt({userPassword:a.m,ownerPassword:b64(crypto.getRandomValues(new Uint8Array(24))),permissions:{printing:'highResolution',modifying:false,copying:false,annotating:false,fillingForms:false,documentAssembly:false}});
  const out=await d.save({useObjectStreams:false});await dropKey(which);return{data:out,name:B.file}}
return{BOOKS,TT,book,pub,approve,setup,open,pack,unpack}})();
