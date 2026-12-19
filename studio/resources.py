"""Produce a single Windows AMD64 COFF resource section using the standard library."""
from struct import pack, pack_into


def icon(size):
    # Draw the same rounded W as the toolbar, in 32-bit BGRA icon format.
    points = [(6,10),(13,27),(18,16),(23,27),(30,10)]
    def dist(x, y, a, b):
        dx, dy = b[0]-a[0], b[1]-a[1]
        u = max(0,min(1, ((x-a[0])*dx + (y-a[1])*dy)/(dx*dx+dy*dy)))
        return (x-a[0]-u*dx)**2 + (y-a[1]-u*dy)**2
    pixels = bytearray()
    for row in reversed(range(size)):
        for col in range(size):
            x, y = (col+.5)*36/size, (row+.5)*36/size
            if max(abs(x-18)-8,0)**2 + max(abs(y-18)-8,0)**2 > 100:
                pixels.extend(bytes(4))
            elif min(dist(x,y,a,b) for a,b in zip(points,points[1:])) < 3.8:
                pixels.extend((48,44,10,255))
            else:
                pixels.extend((208,239,119,255))
    return pack("<IiiHHIIiiII",40,size,size*2,1,32,0,len(pixels),0,0,0,0)+pixels+bytes(((size+31)//32)*4*size)


def aligned(b):
    return b + bytes((-len(b))%4)


def version():
    def wide(s):
        return (s+"\0").encode("utf-16-le")
    def block(key,value=b"",children=(),text=False):
        body=aligned(pack("<HHH",0,len(value)//(2 if text else 1),int(text))+wide(key))+value
        for child in children:
            body=aligned(body)+child
        return pack("<H",len(body))+body[2:]
    fixed=pack("<13I",0xFEEF04BD,0x10000,0x10001,3,0x10001,3,0x3F,2,0x40004,1,0,0,0)
    fields={"FileDescription":"Watchkit local security tools","FileVersion":"1.1.0-rc.3",
            "InternalName":"Watchkit","OriginalFilename":"Watchkit.exe",
            "ProductName":"Watchkit","ProductVersion":"1.1.0-rc.3"}
    strings=block("040904B0",children=[block(k,wide(v),text=True) for k,v in fields.items()],text=True)
    table=block("StringFileInfo",children=[strings],text=True)
    var=block("VarFileInfo",children=[block("Translation",pack("<HH",0x409,1200))],text=True)
    return block("VS_VERSION_INFO",fixed,[table,var])


def windows_resources():
    sizes=[16,32,48,64,128]
    icons={i:icon(s) for i,s in enumerate(sizes,1)}
    group=pack("<HHH",0,1,len(icons))+b"".join(pack("<BBBBHHIH",s,s,0,0,1,32,len(icons[i]),i) for i,s in enumerate(sizes,1))
    manifest=b'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
 <assemblyIdentity name="Watchkit.Desktop" processorArchitecture="amd64" version="1.1.0.3" type="win32"/>
 <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges>
 <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
 </requestedPrivileges></security></trustInfo>
 <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1"><application>
 <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
 </application></compatibility>
</assembly>'''
    tree={3:icons,14:{1:group},16:{1:version()},24:{1:manifest}}
    content=bytearray()
    offsets=[]
    def directory(mapping,level=0):
        start=len(content)
        content.extend(pack("<IIHHHH",0,0,0,0,0,len(mapping))+bytes(8*len(mapping)))
        for i,(key,value) in enumerate(sorted(mapping.items())):
            target=len(content)
            if level<2:
                directory(value if level==0 else {1033:value},level+1)
                target |= 0x80000000
            else:
                offsets.append(target)
                content.extend(pack("<IIII",target+16,len(value),0,0)+aligned(value))
            pack_into("<II",content,start+16+i*8,key,target)
    directory(tree)
    reloc=b"".join(pack("<IIH",offset,0,3) for offset in offsets)
    header=pack("<HHIIIHH",0x8664,1,0,60+len(content)+len(reloc),1,0,0)
    section=pack("<8sIIIIIIHHI",b".rsrc",0,0,len(content),60,60+len(content),0,len(offsets),0,0x40000040)
    symbol=pack("<8sIhHBB",b".rsrc",0,1,0,3,0)
    return header+section+content+reloc+symbol+pack("<I",4)
