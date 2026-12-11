import urllib.request,hashlib,zipfile,pathlib,json
root=pathlib.Path.cwd()
items=[('xray','https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-windows-64.zip','1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d')]
for name,url,digest in items:
    p=root/'downloads'/(name+'.zip')
    if not p.exists():
        urllib.request.urlretrieve(url,p)
    actual=hashlib.sha256(p.read_bytes()).hexdigest()
    if actual!=digest: raise ValueError('hash mismatch: '+name)
    with zipfile.ZipFile(p) as z:
        print(name,z.namelist())
        for n in z.namelist():
            base=pathlib.PurePosixPath(n).name
            if base.lower() in [name+'.exe','wintun.dll','license','license.txt','license.md','license-wintun']:
                target=root/'release'/'PhoneVpn-v1.0.3'/('licenses' if 'license' in base.lower() else 'core')
                target.mkdir(exist_ok=True,parents=True)
                (target/('Wintun-LICENSE' if base.lower()=='license-wintun' else name+'-LICENSE' if 'license' in base.lower() else base)).write_bytes(z.read(n))
print('Verified official Xray release SHA-256 digest.')
