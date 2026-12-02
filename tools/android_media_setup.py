"""Pin LGPL Android shared FFmpeg artifacts for the test player's decoder."""
from android_bootstrap import BASE, download
import concurrent.futures, json, shutil, tarfile

TAG = 'Release-Android-2026-08-06'
RELEASES = 'https://github.com/tqk2811/FFmpegBuild/releases'
DIGESTS = {
    'arm64-v8a': 'af2a86049da8eb14a6cbc7516350b577712fdaccb3a63c944e7a03ed4847eea0',
    'x86_64': '4e445a67df2684a5fd7f21137b93bedc8f05b3d4413fa9f6ad75973542fd944d',
}

def install(abi):
    name = f'ffmpeg-n7.1.5-1-g7d0e84200-android-{abi}-lgpl-shared-full.tar.xz'
    digest = DIGESTS[abi]
    path = download(f'{RELEASES}/download/{TAG}/{name}', name, digest)
    dest = BASE / 'ffmpeg' / abi
    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, 'r:xz') as tar:
        members=tar.getmembers()
        for member in members:
            if not member.isfile():continue
            parts=member.name.split('/')
            # Keep archive layout, but do not install an executable or follow links.
            out=dest.joinpath(*parts)
            if not out.resolve().is_relative_to(dest.resolve()):raise RuntimeError('Unsafe archive path')
            out.parent.mkdir(parents=True, exist_ok=True)
            with tar.extractfile(member) as src,out.open('wb') as target:shutil.copyfileobj(src,target)
    receipt={'abi':abi,'release':f'{RELEASES}/tag/{TAG}','asset':name,'sha256':digest,'upstream_digest':'sha256:'+digest}
    (dest/'provenance.json').write_text(json.dumps(receipt,indent=2),encoding='utf-8')
    print(json.dumps(receipt),flush=True)

if __name__=='__main__':
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:list(pool.map(install,['arm64-v8a','x86_64']))
