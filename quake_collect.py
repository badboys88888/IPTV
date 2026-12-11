#!/usr/bin/env python3
import json,os,urllib.request,time
KEY=os.getenv("QUAKE_KEY") or open(os.path.expanduser("~/fofa-collect/quake_key.txt")).read().strip()
def q(query,size=100):
 req=urllib.request.Request('https://quake.360.net/api/v3/search/quake_service',data=json.dumps({"query":query,"start":0,"size":size}).encode(),headers={'Content-Type':'application/json','X-QuakeToken':KEY})
 d=json.load(urllib.request.urlopen(req,timeout=30))
 out=[]
 for x in d.get('data',[]):
  h=x.get('hostname') or x.get('ip')
  if h: out.append(f"{h}:{x['port']}")
 return out
provs={"sciptv":"四川","bjiptv":"北京","cqiptv":"重庆","fjiptv":"福建","gdiptv":"广东","gxiptv":"广西","gziptv":"贵州","hbiptv":"湖北","hebiptv":"河北","henaniptv":"河南","hniptv":"湖南","jsiptv":"江苏","jxiptv":"江西","nmiptv":"内蒙古","sdiptv":"山东","shiptv":"上海","shxiptv":"陕西","sxiptv":"山西","tjiptv":"天津","xjiptv":"新疆","yniptv":"云南","zjiptv":"浙江"}
for cat,prov in provs.items():
 hosts=q(f'udpxy AND province:"{prov}"'); print(cat,len(hosts))
 open(f'ips_{cat}.txt','w').write('\n'.join(sorted(set(hosts)))+'\n'); time.sleep(2)
for country in ["CN","JP","KR","US","SG","DE","HK","TW"]:
 hosts=q(f'"Directory listing for /" AND body:"sub" AND country:"{country}"'); print('node',country,len(hosts))
 open('ips_node.txt','a').write('\n'.join(hosts)+'\n'); time.sleep(2)
