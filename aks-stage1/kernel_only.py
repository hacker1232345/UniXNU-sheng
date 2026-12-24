#!/usr/bin/env python3
"""Disposable macOS runner. Produce a sealed kernel only. No device access or provisioning."""
from pathlib import Path
import hashlib,os,platform,re,shutil,struct,subprocess,sys,tempfile,tomllib,json,uuid
from minimal_input import PROFILE,sha,require,materialize
HERE=Path(__file__).resolve().parent
def run(*args,**kw):
    subprocess.run(list(map(str,args)),check=True,**kw)
def git(repo,*args):
    return subprocess.check_output(['git','-C',str(repo),*args],text=True).strip()
def pin(repo,rev):
    require(repo.is_dir() and git(repo,'rev-parse','HEAD')==rev,'wrong source '+repo.name)
def bind(config,volume):
    ident=str(uuid.UUID(volume)).upper()
    text,n=re.subn(r'^CONFIG_XNU_OWNER_DATA_VOLUME_UUID=.*$',f'CONFIG_XNU_OWNER_DATA_VOLUME_UUID="{ident}"',config,flags=re.M)
    require(n==1,'Data UUID must occur exactly once')
    return text
def arguments(board,output,aks,uefi):
    return ['-D',str(board),'--out',str(output),'--os','macos-27','--gpu-backend','native','--local-module','driver:AppleKeyStoreState='+str(aks),'--uefi',str(uefi)]
def check_board(board):
    b=tomllib.loads((board/'board.toml').read_text())
    u=b['userdata']
    require((u['first_lba'],u['last_lba'])==(13892352,30669816),'unexpected target')
    require(b['os_overrides']['macos-27.3-26C5035r']['payload']['runtime']['data_gib']==44,'unexpected Data size')
def main():
    require(platform.system()=='Darwin' and platform.machine()=='arm64','needs Apple Silicon Mac, prepared OS inputs and Xcode')
    require(len(sys.argv)==3,'kernel_only.py WORK_ROOT PRIVATE_BINARY_INPUT')
    base=Path(sys.argv[1]).resolve(strict=True)
    private=Path(sys.argv[2]).resolve(strict=True)
    require(private.parent==base and private.stat().st_size==2043,'bad private input')
    raw=private.read_bytes()
    private.unlink()
    m=dict(configuration='sheng_macos_defconfig',os_profile=PROFILE,revisions={
        'driver:AppleKeyStoreState':'f08daaacce161c5eb462c5fc29fc3aded248e1a9',
        'driver:ShengUfs':'d9cdb02ce0f9a601224612cbbc791dc71c101801',
        'driver:Adreno740':'0bd6c5e4528833401bd635224862c3f111587866'})
    core,board,uefi=base/'UniXNU',base/'device',base/'uefi-sheng'
    require((base/'DISPOSABLE-AKS-BUILD').is_file(),'dedicated disposable copy required')
    require(not (core/'unixnu.local.toml').exists() and not (board/'local.toml').exists(),'unexpected build overrides')
    for key in ('UNIXNU_CONFIG','UNIXNU_OUT','UNIXNU_DATA_RAMDISK','UNIXNU_KERNEL_ARGS','UNIXNU_UNIQUE_CHIP_ID','SHENG_INPUT_B64'):
        require(not os.environ.get(key),'unset '+key)
    for cmd in ('xcrun','llvm-nm','clang++'):
        require(shutil.which(cmd),'missing '+cmd)
    pin(core,'6a8a3639b16b2bae452034e3701b03d8d9a4b111')
    pin(board,'5a4e7ddc60b3ebd6fa7eb2fb978d247751bb35bf')
    pin(uefi,'5ab39e04dc2a06476681588376efde1631f2bb33')
    for repo in (core,board):
        require(not git(repo,'diff','--name-only','HEAD','--ignore-submodules=all'),'dirty tracked sources '+repo.name)
    check_board(board)
    os.umask(0o077)
    os.environ.update(UNIXNU_PAGE_SIZE='16384',UNIXNU_GPU_BACKEND='native',SHENG_RAM_GB='8',UNIXNU_FIRMWARE_DEFINES='SHENG_RAM_GB=8',GIT_ALLOW_PROTOCOL='file:https',GIT_TERMINAL_PROMPT='0',UNIXNU_UEFI=str(uefi),UNIXNU_ROOT=str(core))
    sys.path.insert(0,str(core/'scripts'))
    from unixnu import kernel,payload
    from unixnu.cli import parser
    from unixnu.config import Context
    out=core/'out'
    target=out/'sheng'/m['os_profile']/'sheng_macos'
    require(not target.exists(),'target build directory must start empty')
    stage=base/'aks-work'
    stage.mkdir()
    aks=stage/'AppleKeyStoreState'
    old=core/'drivers/AppleKeyStoreState'
    pin(old,m['revisions']['driver:AppleKeyStoreState'])
    run('git','clone','--no-hardlinks',old,aks)
    pin(aks,m['revisions']['driver:AppleKeyStoreState'])
    for name,digest in [('01-login-v1.patch','9ca86240e07abe06f82c6b924bf141b231e75a8fcf7cb24af0a1c88705b3dda5'),('02-host-v1.patch','c7e48da4166f54c27ac572b0bcb852439b373419842df00ad1b2d8de20298a27')]:
        patch=HERE/name
        require(sha(patch.read_bytes())==digest,'patch mismatch')
        run('git','apply','--check',patch,cwd=aks)
        run('git','apply',patch,cwd=aks)
    require(git(aks,'hash-object','NativeKeyStoreEvents.cpp')=='f1181ddfa4c0182cd88dc0981f29617ec1fd663a','wrong AKS')
    for test in ('test_closed_boundary.py','test_keybag_crypto.py'):
        run(sys.executable,test,cwd=aks)
    ufs=board/'drivers/ShengUfs'
    pin(ufs,m['revisions']['driver:ShengUfs'])
    require(not git(ufs,'diff','--name-only','HEAD'),'need unmodified UFS source')
    run(sys.executable,board/'scripts/target-win11.py',cwd=base)
    def guard_ufs(path):
        f=(path/'RootLayout.h').read_text()
        require('wanted[] = "win11"' in f and 'wanted[] = "userdata"' not in f,'UFS target mismatch')
    guard_ufs(ufs)
    ssl=Path(os.environ['OPENSSL_PREFIX'])
    run('clang++','-std=c++17','-I'+str(ssl/'include'),ufs/'tests/RootLayout.cpp','-L'+str(ssl/'lib'),'-lcrypto','-o',stage/'root-test')
    run(stage/'root-test')
    opts=arguments(board,out,aks,uefi)
    os.chdir(core)
    run(sys.executable,'unixnu','defconfig',m['configuration'],*opts)
    cfg=target/'.config'
    tree=target/'tree'
    dest=tree/'build/verified-root-26C5035r'
    anchor,bundle,ident=materialize(raw,board,dest)
    m['runtime']={'data_volume_uuid':str(ident)}
    cfg.write_text(bind(cfg.read_text(),m['runtime']['data_volume_uuid']))
    ctx=Context(parser().parse_args(['build','kernel',*opts]))
    require(ctx.work.resolve()==target and not ctx.args.data_ramdisk,'unexpected build inputs')
    spec=ctx.board['payload']
    line=payload.check_args(spec['kernel_args'])
    require(sha(line.encode())=='0fcede2875d6f9e6fd64f9634e10196e3cf9c9b42ce64f8b2fb2848f813f48f4' and spec.get('panic_screen') and not spec.get('entry_probe_reset_delay'),'boot recipe mismatch')
    require(spec['install']['confirm_args']==['data-reset=1'],'different boot menu')
    run(sys.executable,'unixnu','fetch',*opts)
    os.environ['GIT_ALLOW_PROTOCOL']='file'
    run(sys.executable,'unixnu','build','kernel',*opts)
    require((tree/'drivers/AppleKeyStoreState').resolve()==aks,'override not selected')
    guard_ufs(tree/'drivers/ShengUfs')
    for name in ('ShengUfs','Adreno740'):
        pin(tree/'drivers'/name,m['revisions']['driver:'+name])
    require(bind(cfg.read_text(),m['runtime']['data_volume_uuid'])==cfg.read_text(),'Data binding changed')
    policy=sha(bundle)
    require(sha((tree/'build/sheng-source-storage/root-policies.bin').read_bytes())==policy,'different signed root headers')
    image=target/'kernel/kernel.macho'
    abi=kernel.adreno_abi_sha256(ctx)
    require(abi,'missing GPU ABI')
    kernel.require_adreno_abi(image,abi)
    payload.check_native_root(image,line.split(),bool(ctx.board.get('adt',{}).get('defaults',{}).get('u32',{}).get('vmm-present')),pmgr_symbol=spec.get('pmgr_symbol'))
    delivery=base/'delivery'
    delivery.mkdir()
    candidate=delivery/'kernel.macho'
    shutil.copyfile(image,candidate)
    run(sys.executable,tree/'scripts/patch-xnu-entry-probe.py',candidate,'--panic-screen','--no-reset',cwd=tree)
    if b'_source_corecrypto14_bootstrap\0' in image.read_bytes():
        # Mirrors payload.py. These are POST coverage inputs only. No argument is added to the boot menu.
        post_args=' '.join([line,*spec['install']['confirm_args']])
        run(sys.executable,tree/'scripts/seal-source-crypto-kernel.py',candidate,'--kernel-args',post_args,cwd=tree,env=dict(os.environ,**kernel.version_env({},ctx)))
    sealed=candidate.read_bytes()
    require(anchor in sealed and str(ident).upper().encode() in sealed,'wrong sealed kernel binding')
    record=dict(input=sha(raw),cmd=sha(line.encode()),abi=abi,sealed=sha(sealed),aks_blob=git(aks,'hash-object','NativeKeyStoreEvents.cpp'))
    candidate.with_suffix('.review.json').write_text(json.dumps(record)+'\n')
    print('Kernel only. Manual review required.')
if __name__=='__main__':main()
