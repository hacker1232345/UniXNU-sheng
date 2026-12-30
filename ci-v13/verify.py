"""Read-only verification of the packed sheng v1.1.2 runtime. No device I/O."""
from pathlib import Path, PurePosixPath
import hashlib, json, os, re, struct, subprocess, sys, tomllib, zlib

sha = lambda data: hashlib.sha256(data).hexdigest()
DAEMON = 'fingerprint/sheng-biometricd'
OVERLAY = 'libexec/biometrickitd'
GPU = 'GPUBundles/NativeAdrenoMetal.bundle/Contents/MacOS/NativeAdrenoMetal'
SERVICES = [GPU, 'bin/unixnu-wpa_supplicant', 'bin/unixnu-power-bridge', 'bootshim/apfs_boot_util']
PIN = {
    'device': 'd08f67e108e3a123ad42b42c308fbc417da20951',
    'UniXNU': '114d5fa7cfd0a8108a5c40e95dea0fd6c6aa1197',
    'NativeMetal': '2ff51c48d99817a3ae586108388e8a3af4cd219b',
    'uefi-sheng': 'f8cd5789f33614fabee0901fbb512b050efbaa58',
    'device/drivers/QcomIris': '3944d594347d39c4723e6fb41ac37018483e13e5',
    'device/drivers/ShengUfs': 'd9cdb02ce0f9a601224612cbbc791dc71c101801',
    'device/drivers/NativeTouchID': 'efd6177d0dc3057c9be8e8e601cdad8f61c10648',
    'device/drivers/Ath12kWifi': '247804bdb864f8ac7c7f3f105ed00954ebaae171',
    'device/drivers/QcomCamera': '8d4d13150ff062154538525111593afec412b330',
    'UniXNU/drivers/AppleKeyStoreState': '25b0619fcd700be9e3d0289c7a6b7404a6f69df5',
    'UniXNU/drivers/GopFramebuffer': '9c23b508716d5aef18e2cbc319fcb7c8c1e00444',
    'UniXNU/drivers/Adreno740': '9bf9160945029173f2c64a688f8caed8d74927c5',
    'UniXNU/drivers/NativeMetal': '2ff51c48d99817a3ae586108388e8a3af4cd219b',
    'UniXNU/drivers/DarwinBoot': 'e27fa7b0708023282b7bc9850e2b913efe96b51c',
}
COMMON = 'e595ea04228e89752c1081a75bdcdbc513c473d9'
PROFILE = 'macos-27.3-26C5035r'
def check(ok, reason):
    if not ok:
        raise ValueError(reason)

def pins(root, layout=None):
    def at(name):
        top,*rest = name.split('/')
        return root/(layout or {}).get(top,top)/Path(*rest)
    for name, expected in PIN.items():
        rev = subprocess.check_output(['git','-C',str(at(name)),'rev-parse','HEAD'],text=True).strip()
        check(rev == expected, 'revision '+name)
    d = at('device')
    board=tomllib.loads((d/'board.toml').read_text())
    check(board['package']['defconfig'][PROFILE]=='sheng_macos_defconfig','official config')
    check('native_dpu::kMaxLayers,' in (d/'package/ShengDpu9Backend.cpp').read_text(),'4-layer backend')
    check((d/'package/display/GopFramebuffer.patch').is_file(),'GOP frontend patch')
    companion = tomllib.loads((d/'configs/companion-pins.toml').read_text())['companion']
    for n,alias in [('UniXNU','unixnu'),('NativeMetal','nativemetal'),('uefi-sheng','uefi')]:
        check(companion[alias]['commit']==PIN[n],'companion '+n)
    check(tomllib.loads((d/'unixnu.lock').read_text())['source']['sm8550']['commit']==COMMON,'sm8550 lock')
    check(any(s.get('name')=='sm8550' and s.get('commit')==COMMON for s in tomllib.loads((d/'feeds.toml').read_text())['source']),'sm8550 feed')
    check(not (d/'local.toml').exists(),'unexpected override')
    for f in ('drivers/QcomCamera/include/QcomCamPipeline.h','drivers/QcomCamera/kernel/QcomCameraDarwin.cpp',
              'drivers/NativeTouchID/sheng_biometricd.m','drivers/NativeTouchID/sheng_fpc_bridge.c',
              'scripts/build-qcom-camera.py','scripts/stage-fingerprint-firmware.py','scripts/extract-fpcsheng.py'):
        check((d/f).is_file(), 'missing '+f)

def firmware(fw, body):
    check(len(body)==fw['bytes'] and sha(body) in [fw['sha256'],*fw.get('alt_sha256',[])], 'stock TA digest or size')

def staged(device, stage):
    spec=json.loads((device/'firmware/fingerprint/manifest.json').read_bytes())
    check(set(spec['files'])=={'fpcsheng.mbn','keymint.mbn'},'TA names')
    check(json.loads((stage/'report.json').read_text())['staged'] is True,'TA not staged')
    for name,fw in spec['files'].items():
        data=(stage/spec['prefix']/name).read_bytes()
        firmware(fw,data)
        check(data==(device/'.cache'/spec['prefix']/name).read_bytes(),'cache mismatch')
    rec=json.loads((device/'.cache/firmware/sheng/porting-inputs.json').read_text())
    expected=tomllib.loads((device/'board.toml').read_text())['firmware']['image']
    check(rec['archive_deleted'] and rec['archive_sha256']==expected['sha256'] and rec['source_url']==expected['url'],'firmware provenance')

def addon_files(b):
    magic,count,res,total=struct.unpack_from('<8sIIQ',b)
    check(magic==b'NGPUADD2' and total==len(b) and res==0 and 0<count<12000,'addon header')
    at=24
    files={}
    budget=512<<20
    for i in range(count):
        n,mode,size,packed=struct.unpack_from('<IIQQ',b,at)
        at+=24
        check(1<n<=160 and at+n<=total and not b[at+n-1] and 0<packed<=total and size<=budget,'addon bounds')
        name=b[at:at+n-1].decode()
        at+=(n+7)&~7
        check(not name.startswith('/') and '..' not in PurePosixPath(name).parts and '\0' not in name and '\\' not in name and name not in files,'invalid addon name')
        check(at+packed<=total,'addon block bounds')
        z=zlib.decompressobj()
        body=z.decompress(b[at:at+packed],size+1)
        check(z.eof and not z.unused_data and not z.unconsumed_tail and len(body)==size,'compressed addon contents')
        files[name]=(mode,body)
        at+=(packed+7)&~7
        budget-=size
    check(at==total,'addon tail')
    return files

def trust_modules(t):
    n,=struct.unpack_from('<I',t)
    check(0<n<=64,'trust count')
    offsets=(*struct.unpack_from('<%dI'%n,t,4),len(t))
    check(offsets[0]==4+4*n,'trust envelope')
    result=[]
    for start,end in zip(offsets,offsets[1:]):
        check(start+24<=end<=len(t),'trust bounds')
        ver,uid,count=struct.unpack_from('<I16sI',t,start)
        check(ver==2 and end-start==24+24*count and count>0,'trust v2 layout')
        entries=[t[x:x+24] for x in range(start+24,end,24)]
        result.append({row[:20] for row in entries if row[20]==2})
    return result

def menu_check(data):
    entries=tomllib.loads(data.decode())['entry']
    check([e['id'] for e in entries]==['xnu','reset','shutdown'] or [e['id'] for e in entries]==['xnu','reset','shutdown','tools'],'no installer or extra entries')
    check(entries[0]['type']=='xnu' and entries[0]['path']=='Payloads/kernel.macho' and entries[0]['initrd']=='Payloads/scratch-data.img','normal boot target')
    check(all(e['type']=='action' and e['action']==e['id'] for e in entries[1:]),'menu actions')
    line=entries[0]['args']
    a=line.split()
    check(len(line.encode())<1000 and len({s.split('=')[0] for s in a})==len(a),'kernel arguments')
    check({'aks-data-identity=1','aks-keybag=1','aks=1','data-persist=2','native-ufs-root=1','native-source-storage=1',
           'dpu-scanout=2','dpu-vblank=1','fingerprint=1','gpu-metal=1','gpu-addon=1','wifi=5'}.issubset(a),'upgrade flags')
    check(not any(x in data.lower() for x in (b'data-reset',b'passcode-reset',b'aks-data-identity=2',b'init-data',b'enroll',b'aks-per-user=0',b'dpu-layers=1')),'destructive or incompatible switch')
    return line

def inspect_runtime(addon,trust,manifest,stage=None):
    files=addon_files(addon)
    modules=trust_modules(trust)
    check([n for n in files if n.startswith('fingerprint/')]==[DAEMON] and OVERLAY in files,'missing native Touch ID pair')
    check(not any(any(k in n.casefold() for k in ('fingerprint.app','pam_sheng','shengfingerprint.bundle','sheng-fp-','org.unixnu.sheng-fingerprint')) for n in files),'legacy fingerprint payload')
    check(files[DAEMON]==files[OVERLAY] and files[DAEMON][0]&0o111,'daemon mismatch')
    for exe in (DAEMON,*SERVICES):
        check(exe in files and files[exe][1][:4] in (b'\xcf\xfa\xed\xfe',b'\xca\xfe\xba\xbe'),'missing Mach-O '+exe)
    check(set(manifest['files'])=={'fpcsheng.mbn','keymint.mbn'},'TA names')
    tas={}
    for name,spec in manifest['files'].items():
        path=manifest['prefix']+'/'+name
        data=files[path][1]
        firmware(spec,data)
        if stage is not None:
            check(data==(stage/path).read_bytes(),'packed TA changed')
        tas[name]={'bytes':len(data),'sha256':sha(data)}
    return dict(addon_sha256=sha(addon),trust_sha256=sha(trust),addon_entries=len(files),trust_modules=len(modules),
                daemon_sha256=sha(files[DAEMON][1]),services={s:sha(files[s][1]) for s in SERVICES},tas=tas),files,modules

def final(root):
    device=root/'device'
    temp=Path(os.environ['RUNNER_TEMP'])
    work=Path(os.environ['WORK_DIR'])
    stage=temp/'ta-check'
    pins(root)
    staged(device,stage)
    target=temp/'actual-v13'
    read=lambda name:(target/name).read_bytes()
    addon,trust=read('kernel.macho.gpuaddon'),read('kernel.macho.trustcache')
    line=menu_check(read('unixnu.toml'))
    manifest=json.loads((device/'firmware/fingerprint/manifest.json').read_bytes())
    report,files,modules=inspect_runtime(addon,trust,manifest,stage)
    package=json.loads((work/'package.manifest.json').read_bytes())
    check(package['os_profile']==PROFILE, 'os profile')
    check(package['configuration']=='sheng_macos_defconfig', 'defconfig name')
    check(package['kernel_command_line']==line, 'command line')
    check(package['runtime']['inputs']['gpu_addon']==sha(addon) and package['runtime']['inputs']['trust_cache']==sha(trust),'runtime pair')
    uid=package['runtime']['data_volume_uuid'].upper()
    check(read('kernel.macho').count(uid.encode()+b'\0')==1,'Data UUID binding')
    check(package['outputs']['boot.img']['sha256']==sha((work/'boot/boot-8gb.img').read_bytes()),'8GB boot')
    exe=target/'sheng-biometricd'
    exe.write_bytes(files[DAEMON][1])
    exe.chmod(0o700)
    subprocess.run(['codesign','--verify','--strict',str(exe)],check=True)
    info=subprocess.check_output(['codesign','--display','--verbose=4',str(exe)],stderr=subprocess.STDOUT,text=True)
    cd=re.search(r'(?m)^CDHash=([a-f0-9]{40})$',info)
    check('Identifier=org.unixnu.sheng.fp.sheng-biometricd' in info and cd and bytes.fromhex(cd[1]) in modules[-1],'Touch ID signing/trust')
    # Preserve non-secret compilation evidence even for optional board components.
    tree=work/'tree/build'
    names=('KeyStoreProbe.o','ShengDpu9Backend.o','FingerprintProbe.o','ShengPowerPolicy.o','ShengSleep.o',
           'QcomCameraDarwin.o','CameraProbe.o','ShengVirtualUvc.o','libNativeLegacyDisplay.late.a','libShengSourceStorage.a')
    evidence={}
    for item in tree.rglob('*'):
        if item.name in names and item.is_file():
            evidence[item.relative_to(tree).as_posix()]=sha(item.read_bytes())
    report['objects']=evidence
    report['ath12k_objects']=sum(1 for item in (tree/'native-legacy-display/board/ath12k-wifi').rglob('*.o') if item.is_file())
    report['arm64e_patches']=len(package['patches'])
    report['ram_gb']=int(os.environ['SHENG_RAM_GB'])
    report['firmware_archive_sha256']=json.loads((device/'.cache/firmware/sheng/porting-inputs.json').read_text())['archive_sha256']
    report.update(cdhash=cd[1],pins=PIN,sm8550=COMMON,profile=PROFILE,command_sha256=sha(line.encode()),
                  boot_sha256=package['outputs']['boot.img']['sha256'],codesign_strict=True,ta_stage_matches=True)
    Path('artifacts/V13-audit.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print('V13 actual runtime, native Touch ID pair, trust, both stock TAs and upgrade-only menu verified.')

if __name__=='__main__':
    check(__debug__,'optimized Python refused')
    if sys.argv[1]=='pins':
        pins(Path.cwd())
    elif sys.argv[1]=='staged':
        staged(Path.cwd(),Path(sys.argv[2]))
    elif sys.argv[1]=='final':
        final(Path.cwd())
    else:
        raise ValueError('audit action')
