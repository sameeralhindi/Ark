"""docs/guide.md -> guide.html (self-contained, served at /guide). Run: python tools/mkguide.py"""
import os,re,html
root=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))+"/"
md=open(root+"docs/guide.md",encoding="utf-8").read().splitlines()
logo=open(root+"logo.svg",encoding="utf-8").read().replace('<svg ','<svg class="logo" ',1)
def inl(s):
    s=html.escape(s,quote=False)
    s=re.sub(r"`([^`]+)`",r"<code>\1</code>",s)
    return re.sub(r"\*\*([^*]+)\*\*",r"<b>\1</b>",s)
out=[];i=0;lst=None
def close():
    global lst
    if lst: out.append("</%s>"%lst); lst=None
while i<len(md):
    l=md[i]
    if l.startswith("# "): close(); title=l[2:]; i+=1; continue
    if l.startswith("## "):   # id="sN" from "N. Title": the app's per-step ? links open /guide#sN
        close(); num=re.match(r"(\d+)\.",l[3:]); out.append('<h2%s>%s</h2>'%(' id="s%s"'%num.group(1) if num else "",inl(l[3:])))
    elif l.startswith("|"):
        close(); rows=[]
        while i<len(md) and md[i].startswith("|"):
            if not re.match(r"^\|[-| ]+\|$",md[i]): rows.append([c.strip() for c in md[i].strip().strip("|").split("|")])
            i+=1
        out.append("<table><thead><tr>"+"".join("<th>%s</th>"%inl(c) for c in rows[0])+"</tr></thead><tbody>"+"".join("<tr>"+"".join("<td>%s</td>"%inl(c) for c in r)+"</tr>" for r in rows[1:])+"</tbody></table>"); continue
    elif re.match(r"^\d+\. ",l):
        if lst!="ol": close(); out.append("<ol>"); lst="ol"
        out.append("<li>%s</li>"%inl(re.sub(r"^\d+\. ","",l)))
    elif l.startswith("- "):
        if lst!="ul": close(); out.append('<ul>'); lst="ul"
        s=l[2:]
        if s.startswith("[ ] "): out.append('<li class="ck">%s</li>'%inl(s[4:]))
        else: out.append("<li>%s</li>"%inl(s))
    elif l.strip(): close(); out.append("<p>%s</p>"%inl(l))
    i+=1
close()
css="""@page{size:A4;margin:14mm}
:root{--bg:#fff;--fg:#1d2630;--mu:#5b6773;--ln:#cfd6dd;--hd:#eef1f4;--ac:#14857a}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:12.5px/1.45 "Segoe UI",system-ui,sans-serif}
main{max-width:190mm;margin:0 auto;padding:16px}
header{display:flex;gap:12px;align-items:center;border-bottom:2px solid var(--ac);padding-bottom:8px;margin-bottom:10px}
.logo{width:46px;height:46px}h1{margin:0;font-size:22px}.sub{color:var(--mu);font-size:12px}
h2{font-size:14px;margin:16px 0 6px;color:var(--ac);border-bottom:1px solid var(--ln);padding-bottom:2px;break-after:avoid}
p{margin:5px 0}ul,ol{margin:5px 0;padding-left:20px}li{margin:2px 0}
code{font:11px Consolas,"Cascadia Mono",monospace;background:var(--hd);padding:0 3px;border-radius:2px}
table{border-collapse:collapse;width:100%;margin:6px 0;font-size:11px}th,td{border:1px solid var(--ln);padding:3px 5px;vertical-align:top;text-align:left}
th{background:var(--hd)}tr{break-inside:avoid}td:first-child{white-space:nowrap;font-weight:600}
li.ck{list-style:none;margin-left:-18px}li.ck:before{content:"\2610  "}
@media print{main{padding:0;max-width:none}}"""
open(root+"guide.html","w",encoding="utf-8").write(f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Ark guide</title><style>{css}</style></head><body><main><header>{logo}<div><h1>Ark guide</h1><div class="sub">Firewall migration for technicians. Local only.</div></div></header>{"".join(out)}</main></body></html>')
