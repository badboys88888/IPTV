import os;os.makedirs('quake',exist_ok=True)
#!/usr/bin/env python3
import json,os,urllib.request,time,urllib.parse
KEY=os.getenv("QUAKE_KEY",""); COOKIE=os.getenv("QUAKE_COOKIE","")
def q_cookie(query,size=100):
 url='https://quake.360.net/api/v3/search/quake_service'
 req=urllib.request.Request(url,data=json.dumps({"query":query,"start":0,"size":size}).encode(),headers={'Content-Type':'application/json','Cookie':COOKIE})
 d=json.load(urllib.request.urlopen(req,timeout=30)); return d
def q_api(query,size=100):
 req=urllib.request.Request('https://quake.360.net/api/v3/search/quake_service',data=json.dumps({"query":query,"start":0,"size":size}).encode(),headers={'Content-Type':'application/json','X-QuakeToken':KEY})
 return json.load(urllib.request.urlopen(req,timeout=30))
def q(query,size=20):
 d=None
 if COOKIE:
  try: d=q_cookie(query,size)
  except: pass
 if not d or not d.get('data'): print('cookie fail',query); return []
 out=[]
 for x in d.get('data',[]):
  h=x.get('hostname') or x.get('ip')
  if h and '*' not in h: out.append(f"{h}:{x['port']}")
 return out
provs={"sciptv":"四川","bjiptv":"北京","cqiptv":"重庆","fjiptv":"福建","gdiptv":"广东","gxiptv":"广西","gziptv":"贵州","hbiptv":"湖北","hebiptv":"河北","henaniptv":"河南","hniptv":"湖南","jsiptv":"江苏","jxiptv":"江西","nmiptv":"内蒙古","sdiptv":"山东","shiptv":"上海","shxiptv":"陕西","sxiptv":"山西","tjiptv":"天津","xjiptv":"新疆","yniptv":"云南","zjiptv":"浙江"}
for cat,prov in provs.items():
 hosts=q(f'udpxy AND province:"{prov}"'); print(cat,len(hosts))
 open(f'quake/ips_{cat}.txt','a').write('\n'.join(hosts)+'\n'); time.sleep(2)
for country in ["CN","JP","KR","US","SG","DE","HK","TW"]:
 hosts=q(f'title:"Directory listing for /" AND body:"sub" AND country:"{country}"'); print('node',country,len(hosts))
 open('quake/ips_node.txt','a').write('\n'.join(hosts)+'\n'); time.sleep(2)
