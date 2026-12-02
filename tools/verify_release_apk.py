"""Verify the signed universal release APK using public Android build tools."""
import hashlib
import re
import subprocess
import zipfile

PACKAGE = 'org.wwesun2000.mikazukix3'
CERT_SHA256 = '363d444795dd3cecc3580c8cee3170b92afcbfba523be6564e881521e49e04fc'
ABIS = ('arm64-v8a', 'x86_64')
RUNTIME_LIBS = ('libavutil.so', 'libswresample.so', 'libavcodec.so',
                'libavformat.so', 'libswscale.so', 'libc++_shared.so')
APK_FILES = {
    'AndroidManifest.xml', 'resources.arsc', 'classes.dex', 'res/drawable/ic_launcher.xml',
    'assets/FFmpeg-LGPL.txt', 'assets/GPL-3.0.txt', 'assets/NDK-LLVM-NOTICE.txt',
    'assets/THIRD-PARTY-NOTICES.txt', 'assets/ui/moonlit-island.png',
}
V1_SIGNATURE = {'META-INF/MANIFEST.MF', 'META-INF/MIKAZUKI.RSA', 'META-INF/MIKAZUKI.SF'}


def verify_signer(apk, java, build_tools):
    result = subprocess.check_output([java, '-jar', build_tools/'lib/apksigner.jar',
                                      'verify', '--verbose', '--print-certs', apk], text=True)
    lines = result.splitlines()
    if ('Number of signers: 1' not in lines or
            'Signer #1 certificate SHA-256 digest: ' + CERT_SHA256 not in lines):
        raise ValueError('APK signer differs from the released upgrade certificate')


def verify_apk(apk, record, java, build_tools):
    if record['package'] != PACKAGE or record['certificate_sha256'] != CERT_SHA256:
        raise ValueError('Unexpected Android package or signing certificate in provenance')
    verify_signer(apk, java, build_tools)
    subprocess.run([build_tools/'zipalign.exe', '-c', '-P', '16', '4', apk], check=True)
    badging = subprocess.check_output([build_tools/'aapt.exe', 'dump', 'badging', apk],
                                      encoding='utf-8', errors='replace')
    package = re.search(r"^package: name='([^']+)' versionCode='(\d+)' versionName='([^']+)'", badging, re.M)
    if not package or package.groups() != (PACKAGE, str(record['version_code']), record['version_name']):
        raise ValueError('Android package ID or version differs from provenance')
    if f"sdkVersion:'{record['min_api']}'" not in badging.splitlines():
        raise ValueError('Android minimum API differs from provenance')

    libraries = {f'lib/{abi}/{lib}' for abi in ABIS for lib in (*RUNTIME_LIBS, 'libmikazuki.so')}
    required = APK_FILES | libraries
    with zipfile.ZipFile(apk) as archive:
        names = archive.namelist()
        if len(names) != len(set(names)) or set(names) not in (required, required | V1_SIGNATURE):
            raise ValueError('Unexpected, missing or duplicate file in universal APK')
        if sum(entry.file_size for entry in archive.infolist()) > 512 * 1024**2:
            raise ValueError('Unexpected expanded APK size')
        if set(record['native']) != set(ABIS):
            raise ValueError('Android ABI set differs from provenance')
        for abi in ABIS:
            with archive.open(f'lib/{abi}/libmikazuki.so') as lib:
                if hashlib.file_digest(lib, 'sha256').hexdigest() != record['native'][abi]['sha256']:
                    raise ValueError('Android native library differs from provenance for ' + abi)
    print(f"Verified {PACKAGE}, version {record['version_name']} ({record['version_code']}), "
          f"both ABIs and signer {CERT_SHA256}")
