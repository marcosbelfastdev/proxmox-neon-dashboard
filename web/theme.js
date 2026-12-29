/* Temas: poucas cores escolhidas pelo usuário; o resto (vidro, halo, botões) é calculado daqui.
   Carregado no <head>, antes de desenhar, para a página já nascer com o tema deste navegador. */
const THEMES=[
{id:'blockchain',name:'Blockchain',bg:'#06060f',panel:'#100f27',text:'#e4efff',halo:'#38cfff',low:'#22e6ff',mid:'#a45cff',high:'#ff2bd0',on:'#2bffa0',off:'#ff4766',glow:100,fx:true},
{id:'oxygen',name:'Oxygen',bg:'#cfd5dc',panel:'#eef1f4',text:'#1d2733',halo:'#2e9fe0',low:'#1779ba',mid:'#6a55c2',high:'#c2256f',on:'#2a9d52',off:'#cc3a3a',glow:100,fx:false},
{id:'matrix',name:'Matrix',bg:'#020803',panel:'#07170b',text:'#d5ffdf',halo:'#1fd655',low:'#35f06b',mid:'#c9e83a',high:'#ff5a36',on:'#35f06b',off:'#ff5a5a',glow:100,fx:true},
{id:'synthwave',name:'Synthwave',bg:'#150726',panel:'#26103f',text:'#ffeafd',halo:'#ff5fc4',low:'#36e2f5',mid:'#ff9a4d',high:'#ff3d7f',on:'#5dffb0',off:'#ff5470',glow:120,fx:true},
{id:'ember',name:'Ember',bg:'#0d0705',panel:'#1f110c',text:'#ffeede',halo:'#ff9238',low:'#ffc24a',mid:'#ff7a3c',high:'#ff3355',on:'#7be36a',off:'#ff4a4a',glow:80,fx:true},
{id:'daylight',name:'Daylight',bg:'#eef2f8',panel:'#ffffff',text:'#172033',halo:'#7fb2e8',low:'#0b7fab',mid:'#6d4fd0',high:'#c81e78',on:'#1c9a5b',off:'#d2364a',glow:35,fx:false},
{id:'midnight',name:'Midnight Gold',bg:'#05070f',panel:'#0f1526',text:'#f3ecd9',halo:'#e0b24a',low:'#f2c14e',mid:'#5fa8ff',high:'#ff4f7b',on:'#4fe0a0',off:'#ff5a5a',glow:90,fx:true},
{id:'bitcoin',name:'Bitcoin',bg:'#0a0a0c',panel:'#17171b',text:'#f7f2ea',halo:'#f7931a',low:'#f7931a',mid:'#ffd84d',high:'#ff3b4e',on:'#4bd98a',off:'#ff5252',glow:100,fx:true},
{id:'cyberpunk',name:'Cyberpunk',bg:'#0b0a12',panel:'#1a1826',text:'#f7f7e8',halo:'#fcee0a',low:'#05d9e8',mid:'#fcee0a',high:'#ff2a6d',on:'#39ff9f',off:'#ff4d5e',glow:120,fx:true},
{id:'aurora',name:'Aurora',bg:'#04121a',panel:'#0a2230',text:'#e0fbf7',halo:'#2de2b8',low:'#38f0c0',mid:'#6fa8ff',high:'#e06bff',on:'#5cf59a',off:'#ff6476',glow:100,fx:true},
{id:'abyss',name:'Abyss',bg:'#020b18',panel:'#08203a',text:'#dff1ff',halo:'#1f8fff',low:'#35c9ff',mid:'#6f8dff',high:'#ff6f61',on:'#3fe0a8',off:'#ff5d6c',glow:90,fx:true},
{id:'nord',name:'Nord',bg:'#242933',panel:'#323a48',text:'#eceff4',halo:'#88c0d0',low:'#88c0d0',mid:'#c9a5de',high:'#ec8590',on:'#a3be8c',off:'#ec8590',glow:45,fx:false},
{id:'dracula',name:'Dracula',bg:'#1e1f29',panel:'#2d2f3e',text:'#f8f8f2',halo:'#bd93f9',low:'#8be9fd',mid:'#bd93f9',high:'#ff79c6',on:'#50fa7b',off:'#ff6b6b',glow:70,fx:false},
{id:'tokyo',name:'Tokyo Night',bg:'#16161e',panel:'#20222f',text:'#d5dcff',halo:'#7aa2f7',low:'#7dcfff',mid:'#bb9af7',high:'#f7768e',on:'#9ece6a',off:'#f7768e',glow:70,fx:true},
{id:'gruvbox',name:'Gruvbox',bg:'#1d2021',panel:'#302d2b',text:'#f2e3bd',halo:'#d79921',low:'#8ec07c',mid:'#fabd2f',high:'#fb5b45',on:'#b8bb26',off:'#fb5b45',glow:40,fx:false},
{id:'graphite',name:'Graphite',bg:'#0e0f11',panel:'#1c1e21',text:'#eef0f3',halo:'#9aa4b2',low:'#c3ccd8',mid:'#6fa3d8',high:'#ff6b5e',on:'#63d391',off:'#ff6b5e',glow:40,fx:false},
{id:'sakura',name:'Sakura',bg:'#fbe9ef',panel:'#fffafc',text:'#3d2230',halo:'#f29bb8',low:'#c2497a',mid:'#7a5cc4',high:'#d11f3f',on:'#2a8f5c',off:'#d11f3f',glow:45,fx:false},
{id:'mint',name:'Mint',bg:'#e2f3ec',panel:'#fbfffd',text:'#15302a',halo:'#57c7a3',low:'#0f8268',mid:'#2f6fc0',high:'#c9364f',on:'#1f9455',off:'#c9364f',glow:45,fx:false},
{id:'paper',name:'Paper',bg:'#efe6d3',panel:'#fbf6ea',text:'#3a2f22',halo:'#c9a66b',low:'#2e7d5b',mid:'#4a6fa5',high:'#b3261e',on:'#4d7f2a',off:'#b3261e',glow:25,fx:false},
{id:'solarized',name:'Solarized Light',bg:'#e9e2cd',panel:'#fdf6e3',text:'#2f434b',halo:'#6db3d9',low:'#1f78b8',mid:'#7a5fb8',high:'#cb2f6f',on:'#5f7a00',off:'#d1302b',glow:35,fx:false},
{id:'blueprint',name:'Blueprint',bg:'#123a70',panel:'#174682',text:'#f1f7ff',halo:'#cfe3ff',low:'#a9d6ff',mid:'#ffd670',high:'#ffab9b',on:'#93f2b8',off:'#ffb3a6',glow:0,fx:false,look:'blueprint'},
{id:'amber',name:'Amber Terminal',bg:'#0b0600',panel:'#150c00',text:'#ffc56b',halo:'#ff9d00',low:'#ffb000',mid:'#ffd98a',high:'#ff6b35',on:'#d3e36a',off:'#ff5a36',glow:35,fx:false,look:'terminal'},
{id:'tangerine',name:'Tangerine Grove',bg:'#06110b',panel:'#0e2418',text:'#eef7e8',halo:'#35d07f',low:'#4be38c',mid:'#ff9d2e',high:'#ff5722',on:'#7bf59b',off:'#ff6a55',glow:90,fx:true},
{id:'contrast',name:'High Contrast',bg:'#000000',panel:'#000000',text:'#ffffff',halo:'#ffffff',low:'#ffe600',mid:'#00e5ff',high:'#ff7aff',on:'#00ff66',off:'#ff7070',glow:0,fx:false,look:'bold'},
{id:'burgundy',name:'Burgundy',bg:'#26050e',panel:'#430f1e',text:'#ffeadd',halo:'#d9a566',low:'#f0bd7c',mid:'#ff9fb0',high:'#ff7468',on:'#a9d99a',off:'#ff8a80',glow:20,fx:false,look:'serif'},
{id:'forest',name:'Forest',bg:'#12251b',panel:'#1e3a2b',text:'#f3f1dd',halo:'#8cba74',low:'#c3dc82',mid:'#e8bd62',high:'#f48b68',on:'#8fe39a',off:'#ff9a86',glow:10,fx:false,look:'round'},
{id:'lagoon',name:'Lagoon',bg:'#0a666d',panel:'#084a50',text:'#f2fffb',halo:'#5fe0d2',low:'#ffd48f',mid:'#8ff0e2',high:'#ffa28c',on:'#a4f5a0',off:'#ffb3a3',glow:15,fx:false,look:'round'},
{id:'newsprint',name:'Newsprint',bg:'#e9e7e1',panel:'#f7f6f2',text:'#1a1a1a',halo:'#1a1a1a',low:'#333333',mid:'#77706a',high:'#a3121f',on:'#1f6b3a',off:'#a3121f',glow:0,fx:false,look:'serif'},
{id:'swiss',name:'Swiss',bg:'#ffffff',panel:'#ffffff',text:'#0a0a0a',halo:'#0a0a0a',low:'#0047c2',mid:'#0a0a0a',high:'#d9000d',on:'#007a3d',off:'#d9000d',glow:0,fx:false,look:'bold'},
{id:'pocket',name:'Pocket 8-bit',bg:'#a7b56b',panel:'#c9d49a',text:'#1c2a10',halo:'#3d5423',low:'#3b5a1c',mid:'#6b4d0c',high:'#8c1838',on:'#1f6114',off:'#96201d',glow:0,fx:false,look:'terminal'},
{id:'terracotta',name:'Terracotta',bg:'#e59c7a',panel:'#fbefe4',text:'#3a1a10',halo:'#a8452a',low:'#0b5c5e',mid:'#ad4524',high:'#a3123e',on:'#2f7a35',off:'#b3202c',glow:0,fx:false,look:'flat'},
{id:'lavender',name:'Lavender',bg:'#cfc2f7',panel:'#ffffff',text:'#281c52',halo:'#8a68f5',low:'#6236e0',mid:'#c42f86',high:'#cf2150',on:'#18804f',off:'#cf2150',glow:20,fx:false,look:'round'},
{id:'citrus',name:'Citrus',bg:'#ffd23f',panel:'#fffdf3',text:'#2c2300',halo:'#e07b00',low:'#b94e00',mid:'#2e7429',high:'#c2183c',on:'#2e7429',off:'#c2183c',glow:0,fx:false,look:'flat'}];
/* the shape of a theme, apart from its colors: corners, fonts, frame, and background. No `look` = the original glass */
const SANS='system-ui,-apple-system,"Segoe UI",Roboto,sans-serif',MONO='JB,ui-monospace,Menlo,monospace',lines=(c,s,w=1)=>`linear-gradient(${c} ${w}px,transparent ${w}px) 0 0/${s}px ${s}px,linear-gradient(90deg,${c} ${w}px,transparent ${w}px) 0 0/${s}px ${s}px`;
const LOOKS={
glass:{r:14,rb:8,tf:'Orbitron,sans-serif',bf:MONO},
flat:{r:6,rb:5,tf:SANS,bf:SANS,tw:750},
round:{r:26,rb:17,tf:'ui-rounded,"SF Pro Rounded","Arial Rounded MT Bold",'+SANS,bf:SANS,tw:700,bg:(t,a)=>`radial-gradient(${a(t.halo,.2)} 2px,transparent 2.5px) 0 0/26px 26px`},
serif:{r:2,rb:2,tf:'"Iowan Old Style","Palatino Linotype",Palatino,Georgia,serif',bf:'Georgia,"Times New Roman",serif',tw:700,double:1},
bold:{r:0,rb:0,tf:'"Helvetica Neue",Helvetica,Arial,sans-serif',bf:'"Helvetica Neue",Helvetica,Arial,sans-serif',tw:800,w:2},
terminal:{r:0,rb:0,tf:MONO,bf:MONO,tw:700,bg:(t,a)=>`repeating-linear-gradient(0deg,${a(t.text,.055)} 0 1px,transparent 1px 3px)`},
blueprint:{r:0,rb:0,tf:MONO,bf:MONO,tw:700,dash:1,bg:(t,a)=>lines(a(t.text,.15),120)+','+lines(a(t.text,.07),24)}};
const COLORS=['bg','panel','text','halo','low','mid','high','on','off'];
const rgb=h=>[1,3,5].map(i=>parseInt(h.slice(i,i+2),16));
const alpha=(h,a)=>`rgba(${rgb(h)},${Math.min(1,Math.max(0,a)).toFixed(3)})`;
const mix=(a,b,p)=>{const x=rgb(a),y=rgb(b);return'#'+x.map((v,i)=>Math.round(v+(y[i]-v)*p).toString(16).padStart(2,'0')).join('')};
const lum=h=>{const c=rgb(h).map(v=>(v/=255)<=.03928?v/12.92:((v+.055)/1.055)**2.4);return .2126*c[0]+.7152*c[1]+.0722*c[2]};
const contrast=(a,b)=>{const x=lum(a),y=lum(b);return(Math.max(x,y)+.05)/(Math.min(x,y)+.05)};
const isLight=t=>lum(t.panel)>.35;
/* reduz a mistura até o texto ficar legível (4,5:1), se der */
const least=(k,make,read)=>{while(k>.05&&read(make(k))<4.55)k-=.03;return make(k)};
/* backgrounds: any theme can swap the color and the pattern behind the cards; the other colors stay. The choice is kept per theme */
const HUES={red:355,orange:24,gold:46,green:140,teal:178,blue:215,purple:268,pink:322},BACKS=['own','deep','soft',...Object.keys(HUES)],PATTERNS=['own','none','grid','dots','stripes','net'];
const hsl=(h,s,l)=>{const a=s*Math.min(l,1-l),f=n=>{const k=(n+h/30)%12;return Math.round(255*(l-a*Math.max(-1,Math.min(k-3,9-k,1)))).toString(16).padStart(2,'0')};return'#'+f(0)+f(8)+f(4)};
const hue=c=>{const[r,g,b]=rgb(c),m=Math.max(r,g,b),d=m-Math.min(r,g,b);return d?60*(m==r?((g-b)/d+6)%6:m==g?(b-r)/d+2:(r-g)/d+4):null};
const PAT={none:()=>'none',grid:c=>lines(c(.1),44),dots:c=>`radial-gradient(${c(.24)} 1.6px,transparent 2.1px) 0 0/24px 24px`,stripes:c=>`repeating-linear-gradient(135deg,${c(.075)} 0 2px,transparent 2px 16px)`,net:c=>lines(c(.09),44)};
/* each theme's own collection: name, color, two lights (glass themes only), pattern */
const SCENES={
blockchain:'Deep Ledger,071a2e,1f9dff,22e6ff,grid|Violet Chain,1c0b3a,a45cff,5a3cff,net|Magenta Block,2c0826,ff2bd0,a45cff,dots|Mint Node,04241d,2bffa0,22e6ff,net|Carbon,121316,5a6472,38cfff,stripes',
oxygen:'Sky,cfe4f5,2e9fe0,8fd0ff,none|Lilac Air,ddd8f2,6a55c2,2e9fe0,dots|Meadow,d3ead8,2a9d52,8fd6a5,none|Rose Mist,f1d9e4,c2256f,6a55c2,none|Brushed Steel,c3c9d1,8a97a6,2e9fe0,stripes',
matrix:'Code Rain,03150a,35f06b,1fd655,stripes|Lime Circuit,151c04,c9e83a,35f06b,grid|Red Pill,240a06,ff5a36,c9e83a,dots|Blue Pill,05172b,3a8dff,35f06b,net|Phosphor,0b2a18,35f06b,c9e83a,none',
synthwave:'Sunset,381030,ff9a4d,ff5fc4,grid|Neon Grid,0a1238,36e2f5,ff5fc4,grid|Miami,062c38,36e2f5,ff3d7f,dots|Purple Haze,2a1160,8a5cff,ff5fc4,none|Starfield,0a0a18,5a4cff,ff5fc4,net',
ember:'Lava,300c06,ff3355,ff9238,none|Coal,131211,ff7a3c,6b5a50,dots|Golden Hour,2e1d05,ffc24a,ff9238,none|Smoke,23211f,9a8a7c,ff9238,stripes|Blue Flame,081a33,3a8dff,ff7a3c,net',
daylight:'Morning Sky,d9e8fa,7fb2e8,0b7fab,none|Peach,fbe5d8,ff9a6b,c81e78,none|Lavender Fields,e5dffa,6d4fd0,7fb2e8,dots|Spring,dcf2e0,1c9a5b,7fb2e8,none|Lemon,f8f0cc,e8b93a,ff9a6b,dots',
midnight:'Royal Blue,0a1c48,5fa8ff,e0b24a,none|Velvet,2b0a24,ff4f7b,e0b24a,dots|Emerald Night,052a22,4fe0a0,f2c14e,none|Old Gold,2b2006,f2c14e,e0b24a,stripes|Observatory,0b0f22,5f6dff,5fa8ff,net',
bitcoin:'Vault,1c1f26,8a94a6,f7931a,grid|Orange Coin,331a04,f7931a,ffd84d,dots|Cold Storage,071d30,3aa0ff,f7931a,net|Bull Run,062617,4bd98a,ffd84d,stripes|Satoshi Night,17102e,7a5cff,f7931a,net',
cyberpunk:'Night City,081c33,05d9e8,ff2a6d,net|Acid Yellow,2a2803,fcee0a,05d9e8,stripes|Hot Pink,360a22,ff2a6d,fcee0a,grid|Toxic,06281a,39ff9f,fcee0a,dots|Violet Rain,1e0d40,8a4cff,05d9e8,stripes',
aurora:'Polar Night,0a1638,6fa8ff,2de2b8,net|Green Curtain,04301f,5cf59a,38f0c0,none|Violet Sky,221046,e06bff,6fa8ff,none|Glacier,0d3544,8fe4ff,38f0c0,dots|Magnetic Storm,330c30,e06bff,38f0c0,stripes',
abyss:'Coral Reef,330f16,ff6f61,35c9ff,dots|Kelp,05291f,3fe0a8,35c9ff,stripes|Open Sea,05304a,35c9ff,1f8fff,none|Trench,0d0d2c,6f8dff,1f8fff,net|Bioluminescence,042a33,3fe0a8,6f8dff,dots',
nord:'Fjord,1c3345,88c0d0,81a1c1,none|Pine,20352e,a3be8c,88c0d0,dots|Violet Lights,32284a,c9a5de,88c0d0,none|Cabin,3a2722,d08770,ebcb8b,stripes|Snow Night,2f3f58,d8dee9,88c0d0,dots',
dracula:'Castle,2b1f4a,bd93f9,6272a4,none|Blood Moon,3a1420,ff6b6b,ff79c6,none|Bat Wing,121318,6272a4,bd93f9,stripes|Absinthe,123322,50fa7b,8be9fd,dots|Moonlight,15304a,8be9fd,bd93f9,net',
tokyo:'Shibuya,33122e,f7768e,bb9af7,grid|Rain,12283f,7dcfff,7aa2f7,stripes|Neon Alley,251a4c,bb9af7,7dcfff,net|Bamboo,1a2c18,9ece6a,7dcfff,stripes|Lantern,33200f,ff9e64,f7768e,dots',
gruvbox:'Walnut,33231a,d79921,fb5b45,stripes|Moss,28301a,b8bb26,8ec07c,dots|Teal Shelf,18322f,8ec07c,83a598,none|Brick,3a1a15,fb5b45,fabd2f,grid|Slate Blue,1f2d38,83a598,fabd2f,none',
graphite:'Steel Blue,15263a,6fa3d8,9aa4b2,none|Concrete,2a2c30,9aa4b2,c3ccd8,dots|Carbon Fiber,050506,5a6068,9aa4b2,stripes|Oxide,331a14,ff6b5e,9aa4b2,none|Patina,14302a,63d391,9aa4b2,grid',
sakura:'Blossom,fbd5e2,f29bb8,c2497a,dots|Spring Sky,d9e9fa,7ab6f0,f29bb8,none|Matcha,e0efd2,8fbf5a,f29bb8,none|Wisteria,e6dcf8,7a5cc4,f29bb8,none|Tea House,f5e6d0,d9a45f,c2497a,stripes',
mint:'Peppermint,c9f0e0,57c7a3,0f8268,stripes|Sea Glass,cdeaf0,4fb3cf,57c7a3,none|Vanilla,f9f0d3,e8c25a,57c7a3,none|Watermelon,fadcdc,e8707c,57c7a3,dots|Blue Ice,dbe6fa,2f6fc0,57c7a3,none',
paper:'Sage,dbe6d3,2e7d5b,c9a66b,none|Graph Paper,dfe8f0,4a6fa5,c9a66b,grid|Rose Letter,f3dcd6,b3261e,c9a66b,none|Kraft,dfc9a3,a87c3e,c9a66b,dots|Linen,f8f5ee,c9b89a,c9a66b,stripes',
solarized:'Seafoam,cfe6e0,2aa198,1f78b8,none|Blue Dawn,d3e3f1,1f78b8,6db3d9,none|Orchid,efd9e6,cb2f6f,7a5fb8,dots|Olive Field,e4e6bd,5f7a00,b58900,none|Warm Sand,f1dcbc,cb7a16,b58900,stripes',
blueprint:'Night Draft,0a1f40,grid|Green Board,124a38,grid|Sepia Plan,4a3418,grid|Plum Plan,3a2560,dots|Graphite Sheet,2b3138,stripes',
amber:'Green Phosphor,04200c,stripes|Blue Tube,06183a,stripes|Warm Tube,2a1400,dots|Red Alert,300a08,grid|Dark Slate,16191d,stripes',
tangerine:'Orange Peel,36190a,ff9d2e,ff5722,dots|Leaf,0c3a1e,4be38c,ff9d2e,none|Dusk Orchard,2a1038,b06bff,ff9d2e,net|Irrigation,063038,35c4d0,4be38c,stripes|Dry Earth,2b2112,d9a45f,ff9d2e,none',
contrast:'Navy,000a30,none|Deep Green,001f0c,none|Deep Purple,1a0033,none|Black Dots,000000,dots|Black Grid,000000,grid',
burgundy:'Cellar,17110f,dots|Billiard Green,0f2e22,none|Navy Club,101f3d,stripes|Plum,331040,none|Cognac,3d2108,stripes',
forest:'Lake,0f2f3b,none|Autumn,3b210f,dots|Bark,2a211a,stripes|Berry,361526,dots|Fog,2c3a3a,none',
lagoon:'Deep Water,062f4a,none|Sunset Bay,5a2a2a,dots|Palm,0f4a2c,stripes|Night Swim,1a1f4c,dots|Sand Bar,574420,none',
newsprint:'Sunday Pink,f5ddd0,none|Money Pages,f7e4c8,stripes|Blue Edition,d9e3ec,dots|Old Press,e2d8bb,dots|Green Page,dbe6d8,none',
swiss:'Red Poster,ffd9d6,none|Blue Poster,d6e4ff,grid|Yellow Poster,fff0b3,none|Grey Grid,ececec,grid|Mint Poster,d3f2e2,stripes',
pocket:'Grey Shell,c4c4bd,dots|Berry Shell,e0a9b8,dots|Teal Shell,8fc7be,grid|Yellow Shell,e3cf6b,none|Grape Shell,beabdb,stripes',
terracotta:'Olive Grove,c3cc94,none|Aegean,a9cfdf,none|Sandstone,ecd2a4,dots|Rose Clay,e8b1a8,none|Sage Wall,bfd3bf,stripes',
lavender:'Mint Field,c6ecd9,none|Peony,f8cbe0,dots|Blue Hour,c5d8f9,none|Honey,fae3b0,dots|Lilac Rain,e2d8fb,stripes',
citrus:'Lime,cfe86a,dots|Grapefruit,ffb3a0,none|Orange Juice,ffb84d,stripes|Sky Stand,b5e0f5,none|Cream,fff0c2,dots'};
for(const k in SCENES)SCENES[k]=SCENES[k].split('|').map(x=>{const p=x.split(',');return{id:'x-'+p[0].toLowerCase().replaceAll(' ','-'),name:p[0],bg:'#'+p[1],lights:p.length>3?['#'+p[2],'#'+p[3]]:null,pattern:p.at(-1)}});
/* backgrounds of other themes that also suit this one */
const ALSO={
blockchain:'synthwave/neon-grid bitcoin/vault aurora/violet-sky',
oxygen:'daylight/peach paper/linen mint/vanilla',
matrix:'cyberpunk/acid-yellow lagoon/palm aurora/violet-sky',
synthwave:'cyberpunk/hot-pink midnight/emerald-night blockchain/violet-chain',
ember:'midnight/velvet synthwave/sunset aurora/violet-sky',
daylight:'oxygen/rose-mist oxygen/brushed-steel mint/sea-glass',
midnight:'burgundy/navy-club aurora/polar-night burgundy/cognac',
bitcoin:'midnight/velvet synthwave/sunset graphite/carbon-fiber',
cyberpunk:'synthwave/neon-grid synthwave/miami blockchain/magenta-block',
aurora:'midnight/velvet abyss/trench synthwave/purple-haze',
abyss:'aurora/glacier aurora/violet-sky dracula/bat-wing',
nord:'forest/lake graphite/steel-blue dracula/blood-moon',
dracula:'tokyo/shibuya synthwave/purple-haze burgundy/plum',
tokyo:'synthwave/neon-grid aurora/glacier dracula/blood-moon',
gruvbox:'forest/autumn forest/berry nord/violet-lights',
graphite:'nord/snow-night bitcoin/vault blueprint/graphite-sheet',
sakura:'daylight/lemon daylight/peach oxygen/rose-mist',
mint:'solarized/seafoam lavender/lilac-rain sakura/matcha',
paper:'swiss/yellow-poster lavender/lilac-rain solarized/seafoam',
solarized:'paper/sage terracotta/aegean newsprint/money-pages',
blueprint:'graphite/steel-blue abyss/bioluminescence amber/red-alert',
amber:'matrix/phosphor ember/coal gruvbox/walnut',
tangerine:'gruvbox/moss ember/golden-hour lagoon/palm',
contrast:'graphite/carbon-fiber synthwave/starfield amber/red-alert',
burgundy:'midnight/velvet lagoon/sand-bar nord/violet-lights',
forest:'nord/violet-lights burgundy/navy-club lagoon/sunset-bay',
lagoon:'cyberpunk/violet-rain synthwave/miami aurora/glacier',
newsprint:'paper/linen lavender/lilac-rain solarized/seafoam',
swiss:'citrus/cream lavender/blue-hour lavender/peony',
pocket:'terracotta/olive-grove paper/kraft terracotta/aegean',
terracotta:'paper/kraft citrus/grapefruit solarized/warm-sand',
lavender:'mint/sea-glass daylight/peach sakura/matcha',
citrus:'swiss/yellow-poster mint/watermelon solarized/olive-field'};
const LENT=Object.entries(ALSO).map(([k,v])=>[k,v.split(' ').map(x=>{const[from,id]=x.split('/');return SCENES[from].find(s=>s.id=='x-'+id)})]);LENT.forEach(([k,l])=>SCENES[k].push(...l));
const sceneOf=(t,id)=>Object.hasOwn(SCENES,t.id||'')?SCENES[t.id].find(s=>s.id==id):undefined;
/* the background color, pulled back until the title and the texts on it are as readable as before (or 3.4:1 for the large title) */
function backColor(t,id){const light=isLight(t),scene=sceneOf(t,id);if(!scene&&!BACKS.includes(id)||id=='own')return t.bg;
  const read=c=>Math.min(contrast(t.text,c)/1.5,contrast(t.low,c)),want=Math.min(3.4,read(t.bg)),pull=light?'#ffffff':'#000000';
  let c=scene?scene.bg:id=='deep'?mix(t.bg,light?t.text:'#000000',light?.13:.6):id=='soft'?mix(t.bg,light?'#ffffff':mix(t.halo,t.text,.5),light?.6:.13):hsl(HUES[id],light?.62:.6,light?.85:.145),k=0;
  while(read(c)<want&&k++<25)c=mix(c,pull,.08);return c}
/* suggested first: the hues this theme already uses */
const backOrder=t=>{const near=n=>Math.min(...[t.halo,t.low,t.mid,t.high].map(hue).filter(h=>h!=null).map(h=>{const d=Math.abs(h-HUES[n]);return Math.min(d,360-d)}),999);const far=k=>Math.max(...rgb(backColor(t,k)).map((v,i)=>Math.abs(v-rgb(t.bg)[i])))>7;
  return['own',...['deep','soft',...Object.keys(HUES).sort((a,b)=>near(a)-near(b))].filter(k=>far(k)||backOf(t).color==k)]};
let backs={};
const okBack=b=>b&&typeof b=='object'&&(BACKS.includes(b.color)||/^x-[a-z0-9-]{1,30}$/.test(b.color))&&PATTERNS.includes(b.pattern);
function setBacks(o){backs={};for(const k in o||{})if(okBack(o[k])&&(o[k].color!='own'||o[k].pattern!='own'))backs[k]={color:o[k].color,pattern:o[k].pattern};try{localStorage.setItem('fundos',JSON.stringify(backs))}catch{}}
const backOf=t=>Object.hasOwn(backs,t.id)?backs[t.id]:{color:'own',pattern:'own'};
/* the theme as it is seen: with the chosen background in place */
const patternOf=(t,b)=>b.pattern!='own'?b.pattern:sceneOf(t,b.color)?.pattern||'own';
const dress=(t,b=backOf(t))=>{const p=patternOf(t,b);return{...t,bg:backColor(t,b.color),fx:p=='own'?t.fx:p=='net'}};
/* what is painted behind the cards: three soft lights and the pattern */
function backdrop(t,b){const light=isLight(t),g=t.glow/100,s=sceneOf(t,b.color),h=HUES[b.color],p=patternOf(t,b),d=dress(t,b),cool=mix(t.halo,t.mid,.5),look=LOOKS[t.look]&&t.look!='glass'?LOOKS[t.look]:null;
  const[x,y]=s?.lights||(h!=null?[hsl(h,.75,light?.62:.5),hsl((h+28)%360,.7,light?.66:.45)]:[]);
  return{lights:look?['transparent','transparent','transparent']:x?[alpha(x,light?.3:.26),alpha(y,light?.24:.2),alpha(x,light?.2:.14)]:[alpha(t.mid,.3*g),alpha(mix(t.halo,'#0a3cff',light?0:.55),.24*g),alpha(t.high,.17*g)],
    pat:p!='own'?PAT[p](a=>alpha(light?mix(cool,t.text,.4):mix(cool,'#ffffff',.3),light?a*1.5:a)):look?look.bg?look.bg(d,alpha):'none':lines(d.fx?alpha(cool,light?.13:.09):'transparent',44)}}
/* a small picture of a background */
const thumb=(t,b)=>{const{lights:[p,q,r],pat}=backdrop(t,b);return`${pat},radial-gradient(90% 95% at 10% 0%,${p},transparent 75%),radial-gradient(90% 110% at 100% 25%,${q},transparent 75%),radial-gradient(80% 90% at 40% 110%,${r},transparent 75%),${backColor(t,b.color)}`};
let theme=THEMES[0],seen=theme;
let termTheme;   // colors for the console window
function applyTheme(t,b=backOf(t)){
  const back=backdrop(t,b);theme=t;t=seen=dress(t,b);const light=isLight(t),g=t.glow/100,h=a=>alpha(t.halo,a*g),hi=a=>alpha(t.high,a*g),white=a=>`rgba(255,255,255,${a})`;
  const cool=mix(t.halo,t.mid,.5),btn=(c,a)=>mix(t.panel,c,a),dim=least(light?.3:.38,k=>mix(t.text,t.panel,k),c=>Math.min(contrast(c,t.panel),contrast(c,t.bg))),shade=light?alpha(mix(t.text,t.halo,.2),.22):'rgba(0,0,0,.6)';
  /* title of a Compose group: a touch lighter than the card on dark themes, a soft tint on light ones */
  const group=mix(t.panel,mix(t.halo,t.text,light?.15:.5),light?.17:.11);
  const top=light?white(.75):white(.28),face=(c,k0)=>{const k=least(k0,k=>k,k=>contrast(t.text,btn(c,.5*k)));return `linear-gradient(${btn(c,.5*k)},${btn(c,.27*k)} 48%,${btn(c,.19*k)} 52%,${btn(c,.26*k)})`};
  /* colors with a meaning, the same four on every theme: warning, error, information and neutral. Each one is moved toward black or white until it reads on this theme */
  const clear=c=>{let k=0;const m=()=>mix(c,light?'#000000':'#ffffff',k);while(k<.8&&Math.min(contrast(m(),t.panel),contrast(m(),t.bg))<4.6)k+=.04;return m()};
  const away=(c,...l)=>{const h=hue(c);return h!=null&&l.every(x=>{const y=hue(x);if(y==null)return true;const d=Math.abs(h-y);return Math.min(d,360-d)>=35})};
  const warn=clear(light?'#d96b00':'#ff9a2e'),err=clear(t.off),info=clear([t.low,t.halo,t.mid].find(c=>away(c,warn,err))||'#3f9dff');
  const v={warn,warnbg:alpha(warn,.2),err,errtint:alpha(err,.2),info,infobg:alpha(info,.2),neutral:dim,bg:t.bg,bar:alpha(t.bg,.94),ink:t.text,dim,cyan:t.low,violet:t.mid,group,gdim:least(light?.3:.34,k=>mix(t.text,t.panel,k),c=>contrast(c,group)),mag:t.high,green:t.on,red:t.off,glow:g,
    track:light?mix(t.panel,t.text,.14):mix(t.bg,t.text,.11),sunk:light?mix(t.panel,'#ffffff',.6):mix(t.panel,'#000000',.38),pop:alpha(t.panel,.97),
    line:alpha(t.halo,.72),soft:alpha(t.halo,light?.55:.38),rule:alpha(dim,.24),ring:mix(t.halo,light?t.text:'#ffffff',.4),
    aura1:alpha(t.mid,.3*g),aura2:alpha(mix(t.halo,'#0a3cff',light?0:.55),.24*g),aura3:alpha(t.high,.17*g),grid:t.fx?alpha(cool,light?.13:.09):'transparent',
    glass:`linear-gradient(180deg,${light?white(.85):white(.11)} 0,${light?white(.35):white(.032)} 46px,${light?white(.12):white(.012)} 47px,transparent 100%)`,panel:alpha(t.panel,.78),
    halo:`0 0 5px ${h(.65)},0 0 20px ${h(.32)},0 12px 30px ${shade},inset 0 1px 0 ${top},inset 0 0 22px ${h(.08)}`,
    halo2:`0 0 7px ${h(1)},0 0 32px ${h(.52)},0 12px 30px ${shade},inset 0 1px 0 ${top},inset 0 0 22px ${h(.13)}`,
    hot:`0 0 5px ${hi(.65)},0 0 20px ${hi(.32)},0 12px 30px ${shade},inset 0 1px 0 ${top}`,hotline:alpha(t.high,.75),
    offline:alpha(dim,.6),offhalo:`0 0 5px ${alpha(dim,.33*g)},0 10px 24px ${shade},inset 0 1px 0 ${light?white(.6):white(.17)}`,
    bline:mix(cool,t.text,.18),face:face(cool,1),faced:btn(cool,.3),bshade:`0 1px 3px ${shade},inset 0 1px 0 ${light?white(.8):white(.35)}`,btext:light?'none':'0 1px 1px rgba(0,0,0,.67)',
    bhalo:`0 0 6px ${h(1)},0 0 16px ${h(.6)},inset 0 1px 0 ${light?white(.9):white(.45)}`,dline:mix(t.high,t.text,.18),dface:face(t.high,1.15),dhalo:`0 0 6px ${hi(1)},0 0 16px ${hi(.6)},inset 0 1px 0 ${white(.45)}`,
    title:`0 0 18px ${alpha(t.low,.6*g*(light?.4:1))}`,errink:mix(t.off,t.text,light?.35:.68),errbg:alpha(mix(t.panel,t.off,.2),.9),veil:light?alpha(t.text,.45):alpha(mix(t.bg,'#000000',.5),.8)};
  /* YAML colors: the theme's own, pulled toward the text color until they are readable */
  const onSunk=c=>{let k=0;while(k<1&&contrast(mix(c,t.text,k),v.sunk)<4.6)k+=.05;return mix(c,t.text,Math.min(k,1))};
  v.ykey=onSunk(t.low);v.ystr=onSunk(t.on);v.ynum=onSunk(t.mid);v.yvar=onSunk(mix(t.mid,'#ff9a3c',.7));v.ydim=onSunk(dim);
  /* terminal: the usual sixteen colors, leaning toward the theme */
  const on=c=>onSunk(c),up=c=>mix(on(c),t.text,.25),yel=mix(t.mid,'#e8b93a',.7),blu=mix(t.halo,'#4d8dff',.6),mgt=mix(t.high,'#c678dd',.6),cya=mix(t.low,'#35c4d0',.6),gry=mix(v.sunk,t.text,.55);
  termTheme={background:v.sunk,foreground:t.text,cursor:t.low,cursorAccent:v.sunk,selectionBackground:mix(v.sunk,t.halo,.45),black:light?t.text:mix(v.sunk,t.text,.28),red:on(t.off),green:on(t.on),yellow:on(yel),blue:on(blu),magenta:on(mgt),cyan:on(cya),white:light?gry:mix(t.text,v.sunk,.15),
    brightBlack:gry,brightRed:up(t.off),brightGreen:up(t.on),brightYellow:up(yel),brightBlue:up(blu),brightMagenta:up(mgt),brightCyan:up(cya),brightWhite:t.text};
  const name=LOOKS[t.look]?t.look:'glass',k=LOOKS[name];
  Object.assign(v,{r:k.r+'px',rb:k.rb+'px',tf:k.tf,bf:k.bf,tw:k.tw||600,tw2:k.tw||800,ls:name=='glass'?'.06em':'0',cb:`${k.double?3:k.w||1}px ${k.double?'double':k.dash?'dashed':'solid'}`,pat:lines(v.grid,44)});
  if(name!='glass'){   /* solid surfaces: no glass, no gradients, no colored light in the background */
    const soft=t.glow?`0 0 ${Math.round(t.glow/3)}px ${h(.5)}`:'none',lift=name=='round'?`0 6px 18px ${shade}`:'none',btn1=mix(t.panel,t.halo,light?.1:.16);
    Object.assign(v,{pat:k.bg?k.bg(t,alpha):'none',aura1:'transparent',aura2:'transparent',aura3:'transparent',glass:'linear-gradient(transparent,transparent)',panel:t.panel,pop:t.panel,bar:t.bg,line:alpha(t.halo,k.w||k.double?1:.7),
      halo:lift!='none'?lift:soft,halo2:lift!='none'?lift:soft,hot:`0 0 0 1px ${t.high}`,offhalo:lift,title:t.glow&&name=='terminal'?`0 0 8px ${h(1)}`:'none',
      face:`linear-gradient(${btn1},${btn1})`,faced:mix(t.panel,t.halo,.3),bshade:'none',btext:'none',bhalo:`0 0 0 1px ${v.ring}`,dface:`linear-gradient(${mix(t.panel,t.high,.14)},${mix(t.panel,t.high,.14)})`,dhalo:`0 0 0 1px ${t.high}`})}
  [v.aura1,v.aura2,v.aura3]=back.lights;v.pat=back.pat;
  document.documentElement.dataset.look=name;
  const s=document.documentElement.style;for(const k in v)s.setProperty('--'+k,v[k]);
  s.colorScheme=light?'light':'dark';document.querySelector('meta[name=theme-color]').content=t.bg}
function rememberTheme(t){localStorage.setItem('tema',JSON.stringify(t));applyTheme(t)}
const validTheme=t=>t&&COLORS.every(c=>/^#[0-9a-f]{6}$/i.test(t[c]))&&t.glow>=0;
{let t=null;try{setBacks(JSON.parse(localStorage.getItem('fundos')))}catch{}try{t=JSON.parse(localStorage.getItem('tema'))}catch{}applyTheme(validTheme(t)?THEMES.find(x=>x.id==t.id)||t:THEMES[0])}
