// Scan Titan wallpapers — generadores deterministas (sin aleatoriedad real: render reproducible)
function rng(seed){return()=>{seed=(seed*1664525+1013904223)>>>0;return seed/4294967296}}

// Columnas de volcado hexadecimal de fondo
function hexColumns(el, cols, rows, seed){
  const r=rng(seed), H='0123456789ABCDEF';let out='';
  for(let y=0;y<rows;y++){let line=(y*16).toString(16).padStart(8,'0').toUpperCase()+'  ';
    for(let x=0;x<cols;x++){line+=H[(r()*16)|0]+H[(r()*16)|0]+' '}
    out+=line+'\n'}
  el.textContent=out;
}

// Anillos HUD alrededor del logo (SVG)
function hudRings(svg, cx, cy, R){
  const ns='http://www.w3.org/2000/svg';
  const add=(tag,attrs)=>{const e=document.createElementNS(ns,tag);for(const k in attrs)e.setAttribute(k,attrs[k]);svg.appendChild(e);return e};
  add('circle',{cx,cy,r:R,fill:'none',stroke:'rgba(255,43,43,.35)','stroke-width':1.2});
  add('circle',{cx,cy,r:R*1.06,fill:'none',stroke:'rgba(255,43,43,.55)','stroke-width':3,'stroke-dasharray':`${R*.9} ${R*.25} ${R*.15} ${R*.25}`,
    transform:`rotate(-30 ${cx} ${cy})`,style:'filter:drop-shadow(0 0 6px #ff2b2b)'});
  add('circle',{cx,cy,r:R*1.14,fill:'none',stroke:'rgba(53,232,255,.45)','stroke-width':1,'stroke-dasharray':'2 7'});
  add('circle',{cx,cy,r:R*.93,fill:'none',stroke:'rgba(53,232,255,.30)','stroke-width':1.5,'stroke-dasharray':`${R*.35} ${R*1.2}`,transform:`rotate(70 ${cx} ${cy})`});
  for(let a=0;a<360;a+=5){const big=a%30===0, r1=R*1.18, r2=r1+(big?16:7), t=a*Math.PI/180;
    add('line',{x1:cx+r1*Math.cos(t),y1:cy+r1*Math.sin(t),x2:cx+r2*Math.cos(t),y2:cy+r2*Math.sin(t),
      stroke:big?'rgba(255,43,43,.8)':'rgba(255,255,255,.18)','stroke-width':big?2:1})}
  // Barrido tipo radar
  const g=add('defs',{});g.innerHTML=`<linearGradient id="sw" x1="0" y1="0" x2="1" y2="0"><stop offset="0" stop-color="rgba(255,43,43,0)"/><stop offset="1" stop-color="rgba(255,43,43,.28)"/></linearGradient>`;
  const s0=-95*Math.PI/180,s1=-40*Math.PI/180,rr=R*1.06;
  add('path',{d:`M${cx} ${cy} L${cx+rr*Math.cos(s0)} ${cy+rr*Math.sin(s0)} A${rr} ${rr} 0 0 1 ${cx+rr*Math.cos(s1)} ${cy+rr*Math.sin(s1)} Z`,fill:'url(#sw)',opacity:.55});
  // Etiquetas de ángulo
  [['090',90],['270',270]].forEach(([t,a])=>{const rad=(a-90)*Math.PI/180,r3=R*1.18+30;
    const e=add('text',{x:cx+r3*Math.cos(rad),y:cy+r3*Math.sin(rad)+4,fill:'rgba(255,255,255,.35)','font-size':11,'text-anchor':'middle','font-family':'Consolas'});e.textContent=t});
}

// Pistas de circuito cian
function circuits(svg, paths){
  const ns='http://www.w3.org/2000/svg';
  paths.forEach(p=>{const e=document.createElementNS(ns,'path');e.setAttribute('d',p);e.setAttribute('fill','none');
    e.setAttribute('stroke','rgba(53,232,255,.55)');e.setAttribute('stroke-width','1.4');e.setAttribute('style','filter:drop-shadow(0 0 4px #35e8ff)');svg.appendChild(e);
    const m=p.match(/(-?[\d.]+)[ ,](-?[\d.]+)\s*$/);if(m){const c=document.createElementNS(ns,'circle');
      c.setAttribute('cx',m[1]);c.setAttribute('cy',m[2]);c.setAttribute('r',3.5);c.setAttribute('fill','none');
      c.setAttribute('stroke','#35e8ff');c.setAttribute('stroke-width','1.4');svg.appendChild(c)}});
}

// Gráfica de área (ritmo HTTP) — SVG inline
function areaChart(el,w,h,data,color,grad){
  const max=Math.max(...data)*1.15, step=w/(data.length-1);
  const pts=data.map((v,i)=>[i*step,h-(v/max)*h]);
  const line=pts.map((p,i)=>(i?'L':'M')+p[0].toFixed(1)+' '+p[1].toFixed(1)).join(' ');
  const gl=[.25,.5,.75].map(f=>`<line x1="0" x2="${w}" y1="${h*f}" y2="${h*f}" stroke="rgba(255,255,255,.06)"/>`).join('');
  const last=pts[pts.length-1];
  el.innerHTML=`<svg width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" style="overflow:visible">
   <defs><linearGradient id="${grad}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${color}" stop-opacity=".45"/><stop offset="1" stop-color="${color}" stop-opacity="0"/></linearGradient></defs>
   ${gl}<path d="${line} L${w} ${h} L0 ${h} Z" fill="url(#${grad})"/>
   <path d="${line}" fill="none" stroke="${color}" stroke-width="2" style="filter:drop-shadow(0 0 5px ${color})"/>
   <circle cx="${last[0]}" cy="${last[1]}" r="4" fill="${color}" style="filter:drop-shadow(0 0 6px ${color})"/></svg>`;
}

// Barras apiladas: nuevas (rojo) vs resueltas (cian) por día
function trendBars(el,w,h,nuevas,resueltas){
  const n=nuevas.length, bw=w/n*.34, max=Math.max(...nuevas,...resueltas)*1.1, mid=h*.55;
  let s='';for(let i=0;i<n;i++){const x=i*(w/n)+w/n*.15;
    const hn=nuevas[i]/max*mid, hr=resueltas[i]/max*(h-mid);
    s+=`<rect x="${x}" y="${mid-hn}" width="${bw}" height="${hn}" fill="#ff2b2b" style="filter:drop-shadow(0 0 3px #ff2b2b)"/>`;
    s+=`<rect x="${x+bw+2}" y="${mid}" width="${bw}" height="${hr}" fill="#35e8ff" opacity=".85"/>`}
  el.innerHTML=`<svg width="${w}" height="${h}"><line x1="0" x2="${w}" y1="${mid}" y2="${mid}" stroke="rgba(255,255,255,.25)"/>${s}</svg>`;
}

// Dona de severidad
function donut(el,size,parts,center){
  const r=size/2-12, C=2*Math.PI*r, tot=parts.reduce((a,p)=>a+p[0],0);let off=0,s='';
  parts.forEach(([v,c])=>{const len=v/tot*C;s+=`<circle cx="${size/2}" cy="${size/2}" r="${r}" fill="none" stroke="${c}" stroke-width="14"
    stroke-dasharray="${len-3} ${C-len+3}" stroke-dashoffset="${-off}" transform="rotate(-90 ${size/2} ${size/2})" style="filter:drop-shadow(0 0 4px ${c})"/>`;off+=len});
  el.innerHTML=`<svg width="${size}" height="${size}"><circle cx="${size/2}" cy="${size/2}" r="${r}" fill="none" stroke="rgba(255,255,255,.05)" stroke-width="14"/>${s}
   <text x="50%" y="48%" text-anchor="middle" fill="#fff" font-family="Bahnschrift" font-weight="700" font-size="${size*.2}">${center[0]}</text>
   <text x="50%" y="64%" text-anchor="middle" fill="#6b7280" font-family="Consolas" font-size="${size*.075}" letter-spacing="2">${center[1]}</text></svg>`;
}
