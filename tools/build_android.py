"""Reproducible Android native build; Windows player remains its own target."""
from pathlib import Path
import argparse, concurrent.futures, hashlib, json, os, shutil, subprocess, tempfile
from build_public_objects import public_dependencies

ROOT=Path(__file__).resolve().parents[1]
DEPEND=Path(os.environ.get('MIKAZUKI_ANDROID_DEPS', ROOT/'local/dependencies/android')).resolve()
config=DEPEND/'toolchain.json'
TC=json.loads(config.read_text()) if config.exists() else {
    'ndk':os.environ['ANDROID_NDK_HOME'], 'sdk':os.environ['ANDROID_HOME'], 'java':os.environ['JAVA_HOME']}
BIN=Path(TC['ndk'])/'toolchains/llvm/prebuilt/windows-x86_64/bin'
OUT=ROOT/'local/android-build'
SOURCES=list(sorted((ROOT/'port/core').glob('*.cpp')))
SOURCES += [ROOT/'port/platform'/p for p in ['text_layer.cpp','story_localization.cpp','windows/project_game.cpp',
    'windows/project_checkpoint.cpp','windows/project_media.cpp','windows/project_movie.cpp','windows/project_font.cpp','windows/project_audio.cpp']]
SOURCES += list(sorted((ROOT/'port/platform/android').glob('*.cpp')))

def digest(p):
    with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def revision():
    subprocess.run(['git','diff','--quiet','HEAD'],cwd=ROOT,check=True)
    return subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()

def build(abi,jobs,source_root,public_output=None,public_objects=None):
    target={'arm64-v8a':'aarch64-linux-android26','x86_64':'x86_64-linux-android26'}[abi]
    work=public_output or OUT/abi
    work.mkdir(parents=True,exist_ok=True)
    media=DEPEND/'ffmpeg'/abi
    generated=source_root/'local/pc-core/player'
    flags=['--target='+target,'-std=c++20','-O2','-fPIC','-fno-fast-math','-ffp-contract=off','-fexceptions','-frtti',
           '-D_FILE_OFFSET_BITS=64','-I'+str(media/'include'),'-I'+str(generated)]
    sources=[source_root/p.relative_to(ROOT) for p in SOURCES]
    if public_output:
        sources=[p for p in sources if public_dependencies(p.resolve(),set())]
    inputs={p.relative_to(source_root).as_posix():digest(p) for p in sources}
    for folder in ['port/core','port/platform','port/platform/windows','port/platform/android']:
        inputs.update({p.relative_to(source_root).as_posix():digest(p) for p in (source_root/folder).glob('*.hpp')})
    for p in generated.glob('*locale_data.inc'):inputs[p.relative_to(source_root).as_posix()]=digest(p)
    fingerprint=hashlib.sha256(json.dumps(inputs,sort_keys=True).encode()).hexdigest()
    oldpath=work/'build-inputs.json';old=json.loads(oldpath.read_text()) if oldpath.exists() else {}
    previous=work/'build.json'
    previous_build=json.loads(previous.read_text()) if previous.exists() else {}
    headers={k:v for k,v in inputs.items() if not k.endswith('.cpp')}
    headers_changed=(headers!={k:v for k,v in old.items() if not k.endswith('.cpp')} or previous_build.get('flags')!=flags)
    ndk_revision=next(line.split('=',1)[1].strip() for line in (Path(TC['ndk'])/'source.properties').read_text().splitlines() if line.startswith('Pkg.Revision'))
    imported={}
    if public_objects:
        info=json.loads((public_objects/'objects.json').read_bytes())
        if (info['revision'],info['abi'],info['ndk'])!=(revision(),abi,ndk_revision):
            raise ValueError('Android objects differ from the checkout, ABI or NDK')
        expected={p.relative_to(ROOT).as_posix() for p in SOURCES if public_dependencies(p.resolve(),set())}
        if set(info['objects'])!=expected:raise ValueError('Android object set differs from public sources')
        for name,sha in info['objects'].items():
            obj=public_objects/(name.replace('/','_')+'.o')
            if digest(obj)!=sha:raise ValueError('Android CI object mismatch: '+name)
            imported[name]=obj
    def compile(p):
        source=p.relative_to(source_root).as_posix()
        if source in imported:return imported[source]
        name=source.replace('/','_')+'.o';obj=work/name
        if obj.exists() and not headers_changed and old.get(source)==inputs[source]:return obj
        log=work/(name+'.log')
        with log.open('w') as f:r=subprocess.run([str(BIN/'clang++.exe'),*flags,'-c',str(p),'-o',str(obj)],stdout=f,stderr=subprocess.STDOUT)
        if r.returncode:raise RuntimeError(str(p)+'\n'+log.read_text(encoding='utf-8',errors='replace')[-10000:])
        print('compiled',abi,p.name,flush=True);return obj
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:objects=list(pool.map(compile,sources))
    if public_output:
        records={p.relative_to(source_root).as_posix():digest(obj) for p,obj in zip(sources,objects)}
        if 'port/platform/android/audio_device.cpp' not in records:raise ValueError('Android audio backend missing')
        (work/'objects.json').write_text(json.dumps({'revision':revision(),'abi':abi,'ndk':ndk_revision,'objects':records},indent=2))
        print('Public Android objects:',len(records))
        return
    oldpath.write_text(json.dumps(inputs,indent=2),encoding='utf-8')
    exe=work/'libmikazuki.so'
    if not any(p.name=='native_bridge.cpp' for p in SOURCES):print('Objects ready; awaiting bridge');return
    rsp=work/'link.rsp'
    params=['--target='+target,'-shared','-Wl,-z,max-page-size=16384','-Wl,--no-undefined','-Wl,-soname,libmikazuki.so',
            *map(str,objects),'-L'+str(media/'lib'),'-lavformat','-lavcodec','-lavutil','-lswscale','-lswresample',
            '-landroid','-ljnigraphics','-laaudio','-llog','-o',str(exe)]
    rsp.write_text('\n'.join('"'+v.replace('\\','/')+'"' for v in params),encoding='utf-8')
    with (work/'link.log').open('w') as log:r=subprocess.run([str(BIN/'clang++.exe'),'@'+str(rsp)],stdout=log,stderr=subprocess.STDOUT)
    if r.returncode:raise RuntimeError((work/'link.log').read_text()[-12000:])
    subprocess.run([str(BIN/'llvm-strip.exe'),'--strip-debug',str(exe)],check=True)
    changed=[k for k,v in inputs.items() if digest(source_root/k)!=v]
    if changed:raise RuntimeError('Sources changed during build: '+str(changed))
    (work/'build.json').write_text(json.dumps({'abi':abi,'target':target,'source_fingerprint':fingerprint,'inputs':inputs,
        'flags':flags,'output':str(exe),'sha256':digest(exe),'ndk':ndk_revision,
        'public_revision':info['revision'] if public_objects else None,'public_objects':len(imported)},indent=2),encoding='utf-8')
    print('linked',abi,exe.stat().st_size,digest(exe),flush=True)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--abi',choices=['arm64-v8a','x86_64'],default='arm64-v8a');p.add_argument('--jobs',type=int,default=4)
    p.add_argument('--inputs',type=Path,help='Verified private inputs to overlay on a temporary copy of the public source.')
    group=p.add_mutually_exclusive_group()
    group.add_argument('--public-output',type=Path,help='Compile just the public objects in a clean public checkout.')
    group.add_argument('--public-objects',type=Path,help='Use public Android objects from this exact commit and ABI.')
    a=p.parse_args()
    if a.inputs:
        if a.public_output:p.error('Public compilation uses the clean checkout only')
        OUT.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(prefix='source-',dir=OUT) as tmp:
            stage=Path(tmp);shutil.copytree(ROOT/'port',stage/'port')
            for name,expected in json.loads((ROOT/'local-build-inputs.json').read_bytes())['private_inputs'].items():
                dest=stage/name;dest.parent.mkdir(parents=True,exist_ok=True)
                shutil.copyfile(a.inputs/name,dest)
                if digest(dest)!=expected:raise ValueError('Private input mismatch: '+name)
            build(a.abi,a.jobs,stage,public_objects=a.public_objects)
    else:
        build(a.abi,a.jobs,ROOT,a.public_output,a.public_objects)
