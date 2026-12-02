import json,urllib.request
d=json.load(urllib.request.urlopen("http://127.0.0.1:666/api/status",timeout=6))
print("overall:",d.get("overall"),"| autofix:",d.get("autofix"))
ch=d.get("checks")
def row(code,status,detail):
    print("%-5s %-5s %s"%(code,status,(detail or "")[:90]))
if isinstance(ch,dict):
    for c in sorted(ch,key=lambda x:int("".join(filter(str.isdigit,x)) or 0)):
        v=ch[c]; row(c,v.get("status"),v.get("detail"))
elif isinstance(ch,list):
    for v in sorted(ch,key=lambda v:int("".join(filter(str.isdigit,str(v.get("code","")))) or 0)):
        row(v.get("code"),v.get("status"),v.get("detail"))
inc=d.get("incidents") or []
if inc:
    print("--- incidents ---")
    for i in inc:
        print("%-4s %-5s %s"%(i.get("code"),i.get("sev"),i.get("title")))
