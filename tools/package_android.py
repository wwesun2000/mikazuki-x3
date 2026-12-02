"""Compile the Java touch shell, assemble and sign a local test APK."""
from pathlib import Path
import argparse, json, os, shutil, subprocess, tempfile, zipfile
from xml.etree import ElementTree
from build_android import ROOT,DEPEND,TC,OUT,digest,revision

APP=ROOT/'port/platform/android/app'
TEST_CERT='363d444795dd3cecc3580c8cee3170b92afcbfba523be6564e881521e49e04fc'

def run(args):subprocess.run(list(map(str,args)),check=True)

def compile_shell(work):
    sdk=Path(TC['sdk']);bt=sdk/'build-tools/35.0.0';java=Path(TC['java'])/'bin'
    android=sdk/'platforms/android-35/android.jar'
    resources=work/'resources.zip'
    run([bt/'aapt2.exe','compile','--dir',APP/'res','-o',resources])
    unsigned=work/'unsigned.apk';generated=work/'generated';generated.mkdir(exist_ok=True)
    run([bt/'aapt2.exe','link','-I',android,'--manifest',APP/'AndroidManifest.xml','--java',generated,'-o',unsigned,resources])
    classes=work/'classes';classes.mkdir(exist_ok=True)
    sources=list((APP/'src').rglob('*.java'))+list(generated.rglob('*.java'))
    # Android's API stubs deliberately omit LambdaMetafactory. Compile against
    # the JDK 8 language runtime; D8 desugars lambdas for the declared min API.
    run([java/'javac.exe','-encoding','UTF-8','--release','8','-classpath',android,'-d',classes,*sources])
    jar=work/'classes.jar'
    with zipfile.ZipFile(jar,'w') as z:
        for p in classes.rglob('*.class'):z.write(p,p.relative_to(classes).as_posix())
    dex=work/'dex';dex.mkdir(exist_ok=True)
    run([java/'java.exe','-cp',bt/'lib/d8.jar','com.android.tools.r8.D8','--min-api','26','--lib',android,'--output',dex,jar])
    with zipfile.ZipFile(unsigned,'a',compression=zipfile.ZIP_DEFLATED) as z:
        z.write(dex/'classes.dex','classes.dex')
    return unsigned

def main(abi,shell_output,shell_input,keystore):
    version=ElementTree.parse(APP/'AndroidManifest.xml').getroot().get('{http://schemas.android.com/apk/res/android}versionName')
    if not version or any(c not in '0123456789abcdefghijklmnopqrstuvwxyz.-' for c in version):raise ValueError('Invalid APK version')
    work=OUT/('apk-'+abi);work.mkdir(parents=True,exist_ok=True)
    bt=Path(TC['sdk'])/'build-tools/35.0.0';java=Path(TC['java'])/'bin'
    if shell_input:
        info=json.loads((shell_input/'shell.json').read_bytes())
        if info['revision']!=revision() or digest(shell_input/'shell.apk')!=info['sha256']:
            raise ValueError('Android shell differs from the checkout or CI receipt')
        unsigned=work/'unsigned.apk'
        shutil.copyfile(shell_input/'shell.apk',unsigned)
    else:
        unsigned=work/'unsigned.apk'
        with tempfile.TemporaryDirectory(dir=work) as temp:
            shutil.copyfile(compile_shell(Path(temp)),unsigned)
    if shell_output:
        shell_output.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(unsigned,shell_output/'shell.apk')
        (shell_output/'shell.json').write_text(json.dumps({'revision':revision(),'sha256':digest(unsigned)},indent=2))
        return
    if not keystore.is_file():
        raise SystemExit('Supply the existing test signing keystore for compatible upgrades.')
    abis=['arm64-v8a','x86_64'] if abi=='universal' else [abi]
    builds={arch:json.loads((OUT/arch/'build.json').read_bytes()) for arch in abis}
    with zipfile.ZipFile(unsigned,'a',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        libs=['libavutil.so','libswresample.so','libavcodec.so','libavformat.so','libswscale.so','libc++_shared.so']
        for arch in abis:
            native=OUT/arch/'libmikazuki.so'
            if builds[arch]['abi']!=arch or digest(native)!=builds[arch]['sha256']:
                raise ValueError('Native library differs from its build receipt: '+arch)
            if shell_input and builds[arch].get('public_revision')!=info['revision']:
                raise ValueError('Native library and Java shell revisions differ: '+arch)
            media=DEPEND/'ffmpeg'/arch
            for name in libs:z.write(media/'lib'/name,'lib/'+arch+'/'+name)
            z.write(native,'lib/'+arch+'/libmikazuki.so')
        z.write(DEPEND/'ffmpeg'/abis[0]/'LICENSE.txt','assets/FFmpeg-LGPL.txt')
        if (APP/'assets').exists():
            for p in (APP/'assets').rglob('*'):
                if p.is_file():z.write(p,'assets/'+p.relative_to(APP/'assets').as_posix())
    aligned=work/'aligned.apk';run([bt/'zipalign.exe','-P','16','-f','4',unsigned,aligned])
    release=ROOT/'local/releases/android';release.mkdir(parents=True,exist_ok=True)
    apk=release/f'MikazukiX3-Android-{version}-{abi}.apk'
    signed=work/'signed.apk'
    password=['--ks-pass','env:MIKAZUKI_STORE_PASS'] if 'MIKAZUKI_STORE_PASS' in os.environ else []
    run([java/'java.exe','-jar',bt/'lib/apksigner.jar','sign','--ks',keystore,*password,'--out',signed,aligned])
    verified=subprocess.check_output([java/'java.exe','-jar',bt/'lib/apksigner.jar','verify','--verbose','--print-certs',signed],text=True)
    if 'Number of signers: 1' not in verified.splitlines() or 'Signer #1 certificate SHA-256 digest: '+TEST_CERT not in verified.splitlines():
        raise ValueError('APK signer differs from the released upgrade certificate')
    run([bt/'zipalign.exe','-c','-P','16','4',signed])
    os.replace(signed,apk)
    record={'apk':str(apk),'sha256':digest(apk),'bytes':apk.stat().st_size,'abi':abi,'min_api':26,'target_api':35,
        'native':builds if abi=='universal' else builds[abi],'ui_sources':{p.relative_to(ROOT).as_posix():digest(p) for p in (APP/'src').rglob('*.java')},
        'ci_shell':info if shell_input else None,'signer_sha256':TEST_CERT,
        'app_inputs':{str(p.relative_to(ROOT)):digest(p) for p in APP.rglob('*') if p.is_file()},
        'packager_sha256':digest(Path(__file__))}
    (release/f'MikazukiX3-Android-{version}-{abi}.json').write_text(json.dumps(record,indent=2),encoding='utf-8')
    print('APK',apk,apk.stat().st_size,record['sha256'])
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--abi',choices=['arm64-v8a','x86_64','universal'],default='arm64-v8a')
    group=p.add_mutually_exclusive_group()
    group.add_argument('--shell-output',type=Path,help='Build the unsigned Java/resources shell on CI.')
    group.add_argument('--shell-input',type=Path,help='Use the Java/resources shell from this commit.')
    p.add_argument('--keystore',type=Path,default=OUT/'test-signing.keystore')
    a=p.parse_args();main(a.abi,a.shell_output,a.shell_input,a.keystore)
