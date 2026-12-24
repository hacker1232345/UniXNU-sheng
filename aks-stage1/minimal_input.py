"""Private input format: 395-byte verification key, three signed headers, UUID bytes. No disk images."""
from pathlib import Path
import struct,uuid,json,hashlib
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from cryptography.hazmat.primitives import hashes
PROFILE='macos-27.3-26C5035r'
WINDOWS=('OS','SystemOS','App')
def require(ok,msg):
    if not ok:raise ValueError(msg)
def sha(data):return hashlib.sha256(data).hexdigest()
def decode(raw,board):
    require(len(raw)==2043 and raw[:8]==b'VROOTKEY','input framing')
    key=raw[:395]
    ident=uuid.UUID(bytes=raw[-16:])
    require(ident.int!=0,'Data identity')
    vk=rsa.RSAPublicNumbers(int.from_bytes(key[392:],'big'),int.from_bytes(key[8:392],'big')).public_key()
    require(vk.key_size==3072,'unexpected public key length')
    bundle=struct.pack('<8sQQQ',b'VROOTB01',1,3,1712)+b''.join(struct.pack('<QQ',80+i*544,544) for i in range(3))+raw[395:-16]
    records={}
    for i,name in enumerate(WINDOWS):
        offset=395+i*544
        header=raw[offset:offset+544]
        source=board/'scripts/policies'/PROFILE/name
        fixture=(source/'manifest.header.bin').read_bytes()
        rec=json.loads((source/'verification.json').read_bytes())
        require(len(fixture)==544 and fixture[:120]==header[:120] and fixture[152:160]==header[152:160],'policy differs from pinned image')
        require(header[40:56]==uuid.UUID(rec['volume_uuid']).bytes and header[56:88].hex()==rec['image_sha256'],'root image mismatch')
        require(header[120:152].hex()==sha(key),'root key mismatch')
        vk.verify(header[160:],header[:160],padding.PKCS1v15(),hashes.SHA256())
        rec['trusted_key_sha256']=sha(key)
        records[name]=(header,rec)
    return key,bundle,ident,records
def materialize(raw,board,dest):
    key,bundle,ident,records=decode(raw,board)
    from unixnu.root_policies import validate
    dest.mkdir(parents=True,exist_ok=False)
    for name,(hdr,rec) in records.items():
        d=dest/name
        d.mkdir()
        (d/'trusted-key.bin').write_bytes(key)
        (d/'manifest.header.bin').write_bytes(hdr)
        (d/'verification.json').write_text(json.dumps(rec,indent=2)+'\n')
        result=validate(d,rec['image_sha256'],rec['volume_uuid'])
        require(result['manifest.header.bin']==hdr and result['trusted-key.bin']==key,'core preflight failed')
    return key,bundle,ident
