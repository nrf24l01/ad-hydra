#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

# Normal mode prompts for S3 configuration on stdin; no Git or AWS CLI required.
# Optional legacy HTTPS archive/index mode (not used for S3).
DOWNLOAD_URL="${HYDRA_DOWNLOAD_URL:-}"
ARCHIVE_SHA256="${HYDRA_ARCHIVE_SHA256:-}" # Optional trusted checksum of the downloaded archive.
INITIAL_USER="${HYDRA_INITIAL_USER:-hydra-admin}"
INSTALL_UV="${HYDRA_INSTALL_UV:-true}"
UV_URL="https://github.com/astral-sh/uv/releases/download/0.10.9/uv-x86_64-unknown-linux-musl.tar.gz"
UV_SHA256="433e56874739e92c7cfd661ba9e5f287b376ca612c08c8194a41a98a13158aea"
# Actions downloads use a token only for unexpired workflow artifacts.

mode=install
archive=""
output=""
source_kind=""
core_port=14488
core_mode=full
release_version=""
while (($#)); do
  case "$1" in
    --archive) [[ $# -ge 2 ]] || { echo '--archive needs a path' >&2; exit 2; }; archive=$2; shift 2 ;;
    --source) [[ $# -ge 2 ]] || { echo '--source needs s3, github, or github-auth' >&2; exit 2; }; source_kind=$2; shift 2 ;;
    --download-only) [[ $# -ge 2 ]] || { echo '--download-only needs a new directory' >&2; exit 2; }; mode=download; output=$2; shift 2 ;;
    --config-only)
      [[ $# -ge 2 ]] || { echo '--config-only needs a directory' >&2; exit 2; }
      [[ -n "${2//[[:space:]]/}" ]] || { echo '--config-only needs a directory' >&2; exit 2; }
      mode=config; output=$2; shift 2 ;;
    --core-port)
      [[ $# -ge 2 ]] || { echo '--core-port needs a port number' >&2; exit 2; }
      core_port=$2; shift 2 ;;
    --mode)
      [[ $# -ge 2 ]] || { echo '--mode needs full or farm' >&2; exit 2; }
      core_mode=$2; shift 2 ;;
    --version)
      [[ $# -ge 2 ]] || { echo '--version needs a release tag such as v0.2.0' >&2; exit 2; }
      release_version=$2; shift 2 ;;
    -h|--help)
      cat <<'HELP'
Usage: sudo bash install-hydra.sh [--source s3|github|github-auth] [--archive BUILD.tar.gz|BUILD.zip] [--core-port PORT]
       bash install-hydra.sh --download-only NEW_DIRECTORY [--source s3|github|github-auth] [--archive BUILD.tar.gz|BUILD.zip]
       bash install-hydra.sh --config-only DIRECTORY
Default source is S3: enter endpoint, region, bucket, access key ID, secret key
and optional session token on stdin. --source github selects the latest eligible
main-branch GitHub Release, without credentials. --source github-auth selects
the latest Actions archive and requires a repository read token. Set
HYDRA_GITHUB_REPOSITORY to select a fork. --archive installs a downloaded archive without a network
source; HYDRA_DOWNLOAD_URL retains the legacy HTTPS index override.
--core-port PORT serves the Core HTTP console on 127.0.0.1:PORT (default 14488).
--mode full|farm starts Core with every module (default) or in Farm-only mode:
       Farm, flags, submission and settings, without traffic, filters or Guard.
--version TAG installs a chosen versioned release, e.g. v0.2.0 (default: newest).
       It requires --source github; the other sources only provide the newest build.
Use it when that port is taken, for example by Docker: --core-port 18080.
The address stays loopback; only the port changes. Ports below 1024 need root.
--config-only renders operations.json, guard.toml and the systemd units into
DIRECTORY for review; it needs no root, no network and changes nothing on the
host. Existing files in DIRECTORY are preserved unchanged. Set
HYDRA_CONFIG_CORE_UID to render allowed_core_uid without a hydra-core account.
Missing prerequisites are installed automatically as root. No Git/AWS CLI.
Installs on x86_64 Linux with systemd; no Rust, Node or Docker is needed.
Initial credentials are written to /root/hydra-install-credentials.json (0600).
Existing users, configuration, certificates and database are preserved.
HELP
      exit 0 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done
if [[ -n "$archive" && -n "$source_kind" ]]; then
  echo '--archive cannot be combined with --source' >&2; exit 2
fi
if [[ "$core_mode" != full && "$core_mode" != farm ]]; then
  echo "--mode must be full or farm (got '$core_mode')" >&2; exit 2
fi
if [[ -n "$release_version" && ! "$release_version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "--version must be a release tag like v0.2.0 (got '$release_version')" >&2; exit 2
fi
if [[ "$mode" == config && ( -n "$archive" || -n "$source_kind" || -n "$DOWNLOAD_URL" ) ]]; then
  echo '--config-only renders configuration only; it cannot be combined with --source, --archive or HYDRA_DOWNLOAD_URL' >&2; exit 2
fi
if [[ -n "$source_kind" && "$source_kind" != s3 && "$source_kind" != github && "$source_kind" != github-auth ]]; then
  echo '--source must be s3, github, or github-auth' >&2; exit 2
fi
if [[ -n "$archive" ]]; then source_kind=archive
elif [[ -z "$source_kind" ]]; then
  if [[ -n "$DOWNLOAD_URL" ]]; then source_kind=https; else source_kind=s3; fi
fi
# GitHub serves a chosen version from public release assets. S3 serves it
# from the immutable releases/<version>/ keys publish-s3 writes. The default
# (unversioned) S3 keys only provide the newest build.
if [[ -n "$release_version" && "$source_kind" != github && "$source_kind" != s3 ]]; then
  echo "--version needs --source github or --source s3 (both serve versioned builds); '$source_kind' only provides the newest build. Omit --version for that source." >&2; exit 2
fi
# --core-port validation. Only the port changes; the address stays 127.0.0.1.
[[ "$core_port" =~ ^[0-9]{1,5}$ ]] || { echo "--core-port must be a number from 1 to 65535 (got '$core_port')" >&2; exit 2; }
core_port=$((10#$core_port))
(( core_port >= 1 && core_port <= 65535 )) || { echo "--core-port must be 1..65535 (got $core_port)" >&2; exit 2; }
if (( core_port < 1024 )) && [[ $EUID != 0 ]]; then
  echo "--core-port $core_port is privileged (<1024); run as root or choose a port >=1024" >&2; exit 2
fi
if [[ "$mode" == install ]]; then
  [[ $EUID == 0 ]] || { echo 'Run installation as root (sudo bash install-hydra.sh).' >&2; exit 1; }
  [[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || { echo 'This build supports x86_64 Linux.' >&2; exit 1; }
  [[ -d /run/systemd/system ]] || { echo 'A running systemd installation is required.' >&2; exit 1; }
  missing=false
  for command in python3 curl openssl getent groupadd useradd runuser systemctl bwrap nft ss; do
    command -v "$command" >/dev/null || missing=true
  done
  if command -v python3 >/dev/null && ! python3 -c 'import ctypes; ctypes.CDLL("libseccomp.so.2")' >/dev/null 2>&1; then missing=true; fi
  if [[ "$missing" == true ]]; then
    if command -v apt-get >/dev/null; then
      apt-get update
      # nft is required by the Guard INLINE enforcement path: without it the
      # NFQUEUE selectors cannot be installed and enforced services fail.
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 bubblewrap libseccomp2 curl openssl ca-certificates passwd util-linux nftables iproute2
    elif command -v dnf >/dev/null; then
      dnf install -y python3 bubblewrap libseccomp curl openssl ca-certificates shadow-utils util-linux nftables iproute
    else
      echo 'Install python3, bubblewrap, libseccomp, curl, openssl, ca-certificates, nftables, ss and shadow/util-linux tools first.' >&2; exit 1
    fi
  fi
fi
command -v python3 >/dev/null || { echo 'python3 is required.' >&2; exit 1; }
if [[ "$mode" == install ]]; then
  command -v nft >/dev/null || { echo 'setup_nft: Install nftables for Inline blocking.' >&2; exit 1; }
  command -v ss >/dev/null || { echo 'setup_ss: Install iproute2 (iproute on Fedora) to check the console port.' >&2; exit 1; }
  command -v bwrap >/dev/null || { echo 'bubblewrap (bwrap) is required for checker sandboxes.' >&2; exit 1; }
  python3 -c 'import ctypes; ctypes.CDLL("libseccomp.so.2")' || { echo 'libseccomp.so.2 is required for checker sandboxes.' >&2; exit 1; }
fi
python3 - "$mode" "$archive" "$output" "$DOWNLOAD_URL" "$ARCHIVE_SHA256" "$INITIAL_USER" "$INSTALL_UV" "$UV_URL" "$UV_SHA256" "$source_kind" "$core_port" "$core_mode" "$release_version" 3<&0 <<'PY'
import datetime, hashlib, json, os, pathlib, pwd, re, resource, select, shutil, signal, sqlite3, ssl, subprocess, sys, tarfile, tempfile, time, urllib.error, urllib.parse, urllib.request, uuid, zipfile

mode, archive, output, source_url, expected_sha, initial_user, install_uv, uv_url, uv_sha, source_kind, core_port, core_mode, release_version = sys.argv[1:]
core_port = int(core_port)
# Validated here again so the embedded script cannot be misused on its own.
if core_mode not in {'full','farm'}: raise RuntimeError('--mode must be full or farm')
if release_version and not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+',release_version): raise RuntimeError('--version must be a release tag like v0.2.0')
CORE='hydra-core-linux-x86_64-musl'
GUARD='hydra-guard-linux-x86_64-musl'
ALLOWED={CORE,GUARD,'SHA256SUMS','BUILD.txt'}
MAX_DOWNLOAD=256*1024*1024
ROOT=pathlib.Path('/etc/hydra')
DATA=pathlib.Path('/var/lib/hydra-core')
SOCKET='/run/hydra-guard/guard.sock'
CREDENTIALS=pathlib.Path('/root/hydra-install-credentials.json')


def styled(message, color, stream):
    enabled = stream.isatty() and os.environ.get('TERM', '') not in {'', 'dumb'} and 'NO_COLOR' not in os.environ
    return '\033['+color+'m'+message+'\033[0m' if enabled else message


def report(message, color='36', stream=sys.stdout):
    print(styled(str(message), color, stream), file=stream, flush=True)


class DownloadError(RuntimeError):
    def __init__(self, status, curl_code):
        self.status = status
        super().__init__('Download failed (HTTP %s, curl exit %s)' % (status, curl_code))


def require(condition,message):
    if not condition: raise RuntimeError(message)


def digest(path):
    value=hashlib.sha256()
    with open(path,'rb') as stream:
        for chunk in iter(lambda:stream.read(65536),b''): value.update(chunk)
    return value.hexdigest()


def valid_url(url):
    parsed=urllib.parse.urlsplit(url)
    require(parsed.scheme=='https' and parsed.hostname and not parsed.username and not parsed.password,'Download URLs must use HTTPS without embedded credentials')
    return parsed


def curl_quote(value):
    require(not any(ord(character)<32 or ord(character)==127 for character in value),'Invalid control character in download configuration')
    return '"'+value.replace('\\','\\\\').replace('"','\\"')+'"'


def curl_download(url,target,limit,configuration='',follow=True,allow_redirect=False):
    valid_url(url)
    require(shutil.which('curl'),'curl is required for downloads; install curl or run the installer as root')
    version=run('curl','--version').stdout.splitlines()[0]
    match=re.match(r'curl (\d+)\.(\d+)\.(\d+)',version)
    require(match and tuple(map(int,match.groups()))>=(7,75,0),'curl 7.75 or newer is required for S3 signing; update curl using your package manager')
    arguments=['curl','--disable','--config','-','--silent','--show-error','--fail',
        '--proto','=https','--proto-redir','=https','--connect-timeout','20','--max-time','300',
        '--max-filesize',str(limit),'--dump-header','-','--output',str(target)]
    if follow: arguments+=['--location','--max-redirs','3']
    environment=os.environ.copy()
    if environment.get('SSL_CERT_FILE'): environment['CURL_CA_BUNDLE']=environment['SSL_CERT_FILE']
    def bound_file_size(): resource.setrlimit(resource.RLIMIT_FSIZE,(limit,limit))
    try:
        result=subprocess.run(arguments+['--url',url],input=configuration.encode(),stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=environment,timeout=305,preexec_fn=bound_file_size)
    except (OSError,subprocess.TimeoutExpired):
        target.unlink(missing_ok=True);raise RuntimeError('curl download failed or timed out') from None
    require(len(result.stdout)<=256*1024,'Download response headers exceed limit')
    blocks=[part for part in result.stdout.replace(b'\r\n',b'\n').split(b'\n\n') if part.startswith(b'HTTP/')]
    lines=blocks[-1].decode('iso-8859-1').splitlines() if blocks else []
    status=int(lines[0].split()[1]) if lines else 0
    headers={}
    for line in lines[1:]:
        name,separator,value=line.partition(':')
        if separator:
            name=name.lower().strip()
            require(name not in headers or not name.startswith('x-amz-meta-'),'Duplicate S3 release metadata')
            headers[name]=value.strip()
    if allow_redirect and status==302 and headers.get('location'):
        target.unlink(missing_ok=True)
        return headers
    if result.returncode or status!=200:
        target.unlink(missing_ok=True)
        if status==403: raise RuntimeError('Download denied (HTTP 403): the S3 key needs GetObject/read access to the release objects')
        if 300<=status<400: raise RuntimeError('Redirect refused for this download (HTTP %s, curl exit %s)'%(status,result.returncode))
        raise DownloadError(status,result.returncode)
    require(target.is_file() and target.stat().st_size<=limit,'Download exceeds size limit')
    return headers


def download(url,target,token=''):
    parsed=valid_url(url);configuration=''
    if source_kind!='github' and not token and parsed.hostname=='api.github.com':
        token=os.environ.get('HYDRA_GITHUB_TOKEN') or os.environ.get('GH_TOKEN') or os.environ.get('GITHUB_TOKEN')
    if token:
        configuration+='header = '+curl_quote('Authorization: Bearer '+token)+'\n'
    if parsed.hostname=='api.github.com':
        configuration+='header = "X-GitHub-Api-Version: 2022-11-28"\n'
    curl_download(url,target,MAX_DOWNLOAD,configuration)


def download_github_artifact(url,target,token=''):
    parsed=valid_url(url)
    token=token or os.environ.get('HYDRA_GITHUB_TOKEN') or os.environ.get('GH_TOKEN') or os.environ.get('GITHUB_TOKEN')
    configuration=''
    if token: configuration+='header = '+curl_quote('Authorization: Bearer '+token)+'\n'
    if parsed.hostname=='api.github.com':
        configuration+='header = "X-GitHub-Api-Version: 2022-11-28"\n'
    headers=curl_download(url,target,MAX_DOWNLOAD,configuration,follow=False,allow_redirect=True)
    if target.is_file(): return
    location=headers.get('location')
    require(location,'GitHub artifact download did not return a file or signed redirect')
    valid_url(location)
    curl_download(location,target,MAX_DOWNLOAD,follow=True)


def read_s3_input():
    import termios
    with os.fdopen(3,'r') as stream:
        def field(label,hidden=False,optional=False):
            terminal=stream.isatty();previous=None
            if terminal:
                if hidden:
                    previous=termios.tcgetattr(stream.fileno());changed=previous.copy();changed[3]&=~termios.ECHO
                    termios.tcsetattr(stream.fileno(),termios.TCSANOW,changed)
                print(styled(label+': ', '36', sys.stderr),end='',file=sys.stderr,flush=True)
            try: value=stream.readline(4098)
            finally:
                if previous is not None:
                    termios.tcsetattr(stream.fileno(),termios.TCSANOW,previous);print(file=sys.stderr)
            value=value.rstrip('\r\n')
            require(len(value)<=4096,'S3 input field exceeds 4096 characters')
            require(optional or bool(value),'Missing S3 '+label+' on stdin')
            require(not any(ord(character)<32 or ord(character)==127 for character in value),'Invalid control character in S3 input')
            return value
        endpoint=field('endpoint URL').strip();region=field('region').strip();bucket=field('bucket').strip()
        key=field('access key ID',hidden=True);secret=field('secret access key',hidden=True)
        token=field('session token (optional; Enter to skip)',hidden=True,optional=True)
    parsed=valid_url(endpoint)
    require(not parsed.query and not parsed.fragment,'S3 endpoint must not contain a query or fragment')
    require(re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}',region),'Invalid S3 region')
    require(re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]',bucket),'Invalid S3 bucket name')
    return endpoint.rstrip('/'),region,bucket,key,secret,token


def read_github_token():
    token=os.environ.get('HYDRA_GITHUB_TOKEN') or os.environ.get('GH_TOKEN') or os.environ.get('GITHUB_TOKEN')
    if token: return token
    with os.fdopen(3,'r') as stream:
        terminal=stream.isatty();previous=None
        if terminal:
            import termios
            previous=termios.tcgetattr(stream.fileno());changed=previous.copy();changed[3]&=~termios.ECHO
            termios.tcsetattr(stream.fileno(),termios.TCSANOW,changed)
            print(styled('GitHub token with Actions read access: ', '36', sys.stderr),end='',file=sys.stderr,flush=True)
        try: token=stream.readline(4098).rstrip('\r\n')
        finally:
            if previous is not None:
                import termios
                termios.tcsetattr(stream.fileno(),termios.TCSANOW,previous);print(file=sys.stderr)
    require(bool(token) and len(token)<=4096 and not any(ord(character)<32 or ord(character)==127 for character in token),'Missing or invalid GitHub Actions read token')
    return token


def verify_binaries(directory,checks):
    for name,checksum in checks.items():
        require(digest(directory/name)==checksum,'Binary checksum mismatch: '+name)
        with open(directory/name,'rb') as executable: header=executable.read(20)
        require(header[:6]==b'\x7fELF\x02\x01' and header[18:20]==b'\x3e\x00','Expected an x86_64 Linux ELF binary: '+name)
        os.chmod(directory/name,0o755)
    report('Both Hydra binary checksums verified', '32')


def fetch_s3(directory):
    global release_version
    endpoint,region,bucket,key,secret,token=read_s3_input()
    parsed=valid_url(endpoint)
    path=urllib.parse.quote(urllib.parse.unquote(parsed.path).rstrip('/')+'/'+bucket,safe='/-_.~')
    base=urllib.parse.urlunsplit((parsed.scheme,parsed.netloc,path,'',''))
    configuration='aws-sigv4 = '+curl_quote('aws:amz:'+region+':s3')+'\nuser = '+curl_quote(key+':'+secret)+'\n'
    if token: configuration+='header = '+curl_quote('x-amz-security-token: '+token)+'\n'
    configuration+='header = "Cache-Control: no-cache"\n'
    bundle=directory/'verified';bundle.mkdir(mode=0o700);checks={};commit=None
    # `--version` selects the immutable releases/<version>/ prefix that
    # publish-s3 writes; the default keys stay the moving newest build.
    prefix=('releases/'+release_version) if release_version else ''
    for remote,local in [('hydra-core',CORE),('hydra-guard',GUARD)]:
        remote_key=(prefix+'/'+remote) if prefix else remote
        headers=curl_download(base+'/'+remote_key,bundle/local,64*1024*1024,configuration,follow=False)
        sha=headers.get('x-amz-meta-sha256','');current=headers.get('x-amz-meta-commit','');target=headers.get('x-amz-meta-target','')
        require(re.fullmatch(r'[0-9a-f]{64}',sha) and re.fullmatch(r'[0-9a-f]{40}',current) and target=='x86_64-unknown-linux-musl','Missing or invalid S3 release checksum/commit/target metadata')
        require(commit is None or commit==current,'S3 release changed during download: Core and Guard commits differ; retry after publication finishes')
        commit=current;checks[local]=sha
    verify_binaries(bundle,checks)
    (bundle/'SHA256SUMS').write_text(''.join(sha+'  '+name+'\n' for name,sha in checks.items()))
    (bundle/'BUILD.txt').write_text('commit='+commit+'\ntarget=x86_64-unknown-linux-musl\n')
    report('S3 release commit: '+commit)
    return bundle


def fetch_bundle(directory, url=None, token=''):
    source=pathlib.Path(archive) if archive else directory/'download'
    if not archive:
        try:
            download(url or source_url,source,token)
        except DownloadError as error:
            if error.status == 404 and source_kind == 'github':
                raise RuntimeError('No public Hydra install release is available for this repository (HTTP 404). The repository owner must complete a successful release build. Check GitHub Actions, or use --source github-auth with an Actions-read token for an available build.') from None
            raise
    require(source.is_file() and source.stat().st_size<=MAX_DOWNLOAD,'Archive is missing or exceeds 256 MiB')
    with open(source,'rb') as stream: prefix=stream.read(128).lstrip()
    if not archive and prefix.startswith(b'{'):
        require(source.stat().st_size<=2*1024*1024,'Release metadata exceeds 2 MiB')
        catalog=json.loads(source.read_text())
        if 'assets' in catalog:
            tag=catalog.get('tag_name')
            # Releases are versioned (vX.Y.Z); hydra-latest stays readable for
            # repositories that still publish it.
            require(isinstance(tag,str) and (tag.startswith('v') or tag=='hydra-latest'),'Unexpected release tag '+str(tag))
            if release_version:
                # Never install a version other than the one requested.
                require(tag==release_version,'Release %s was not found (server returned %s)'%(release_version,tag))
            asset=next((item for item in catalog['assets'] if item.get('name')=='hydra-linux-x86_64-musl.tar.gz'),None)
            require(asset is not None,'The GitHub release %s has no Hydra Linux archive'%tag)
            source=directory/'release.tar.gz'
            report('Downloading public release: '+tag)
            download(asset['browser_download_url'],source)
            if asset.get('digest'):
                require(asset['digest']=='sha256:'+digest(source),'GitHub release asset digest mismatch')
        else:
            items=[item for item in catalog.get('artifacts',[]) if re.fullmatch(r'hydra-linux-x86_64-musl-[0-9a-f]{40}',item.get('name','')) and not item.get('expired',True) and item.get('workflow_run',{}).get('head_branch')=='main']
            require(items,'No unexpired main-branch Linux build found at the configured artifact index')
            item=max(items,key=lambda item:item.get('created_at',''))
            report('Build: '+item['name'])
            source=directory/'artifact.zip';download_github_artifact(item['archive_download_url'],source,token)
            if item.get('digest'):
                require(item['digest']=='sha256:'+digest(source),'GitHub artifact digest mismatch')
    if expected_sha:
        require(re.fullmatch(r'[0-9a-fA-F]{64}',expected_sha) and digest(source)==expected_sha.lower(),'Archive SHA-256 mismatch')
    if zipfile.is_zipfile(source):
        with zipfile.ZipFile(source) as wrapped:
            members=wrapped.infolist()
            require(len(members)==1 and members[0].filename=='hydra-linux-x86_64-musl.tar.gz','Expected an Actions ZIP containing hydra-linux-x86_64-musl.tar.gz')
            require(members[0].file_size<=MAX_DOWNLOAD and (members[0].external_attr>>16)&0o170000!=0o120000,'Unsafe or oversized artifact ZIP')
            inner=directory/'artifact.tar.gz'
            with wrapped.open(members[0]) as incoming,open(inner,'xb') as outgoing: shutil.copyfileobj(incoming,outgoing,65536)
            source=inner
    unpacked=directory/'verified';unpacked.mkdir(mode=0o700)
    seen=set()
    with tarfile.open(source,'r|*') as package:
        count=0
        for member in package:
            count+=1;require(count<=8,'Too many archive members')
            path=pathlib.PurePosixPath(member.name)
            if member.isdir() and not path.parts: continue
            require(not path.is_absolute() and len(path.parts)==1 and path.name in ALLOWED and member.isfile() and path.name not in seen,'Unsafe or unexpected archive member')
            require(0<=member.size<=(64*1024*1024 if path.name in {CORE,GUARD} else 4096),'Archive member exceeds size bound')
            seen.add(path.name)
            with package.extractfile(member) as incoming,open(unpacked/path.name,'xb') as outgoing: shutil.copyfileobj(incoming,outgoing,65536)
    require({CORE,'SHA256SUMS'}<=seen,'Build must contain the Core binary and SHA256SUMS')
    checks={}
    for line in (unpacked/'SHA256SUMS').read_text().splitlines():
        match=re.fullmatch(r'([0-9a-fA-F]{64}) [ *](hydra-(?:core|guard)-linux-x86_64-musl)',line)
        require(match and match[2] not in checks,'Invalid binary checksum manifest')
        checks[match[2]]=match[1].lower()
    require({CORE, GUARD} <= set(checks), 'Core and Guard checksums required')
    require((unpacked / CORE).is_file() and (unpacked / GUARD).is_file(),
            'checksum manifest names a binary the archive does not contain')
    verify_binaries(unpacked,checks)
    return unpacked


def run(*arguments,check=True):
    result=subprocess.run(arguments,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    if check and result.returncode: raise RuntimeError('%s failed: %s'%(arguments[0],result.stderr.strip()[:1024]))
    return result


def owned_dir(path,user,mode=0o700):
    path=pathlib.Path(path);require(not path.is_symlink(),'Refusing symlink directory: '+str(path))
    path.mkdir(parents=True,exist_ok=True,mode=mode)
    account=pwd.getpwnam(user);os.chown(path,account.pw_uid,account.pw_gid);os.chmod(path,mode)


def write_new(path,content,user,mode=0o600):
    path=pathlib.Path(path)
    if path.exists() or path.is_symlink(): return
    descriptor=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,mode)
    with os.fdopen(descriptor,'w') as target:
        target.write(content);os.fchmod(target.fileno(),mode)
    account=pwd.getpwnam(user);os.chown(path,account.pw_uid,account.pw_gid)

def write_plain(path,content,mode=0o600):
    # Offline rendering has no service accounts to chown to; ownership is
    # applied later by the real install path.
    path=pathlib.Path(path)
    if path.exists() or path.is_symlink(): return False
    descriptor=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,mode)
    with os.fdopen(descriptor,'w') as target:
        target.write(content);os.fchmod(target.fileno(),mode)
    return True

def operations_config(uv_path):
    # 2026-12-13 amendment: the only limit on stored traffic is its total
    # stored size (default 1 GiB); the retired per-service key must not be
    # written into fresh operations files.
    return json.dumps({'traffic_storage_mib':1024,'flag_pattern':'[A-Z0-9]{31}=','auto_submit_captured':False,'checker':None,'host_runtime':{'uv':uv_path,'python_runtime':'uv','system_python':'/usr/bin/python3','work_dir':str(DATA/'farm-host')}},indent=2)+'\n'

def render_config(directory):
    """Render the generated files for review; never mutate host state."""
    require(str(directory).strip() != '','--config-only needs a directory')
    override=os.environ.get('HYDRA_CONFIG_CORE_UID','').strip()
    if override:
        require(re.fullmatch(r'[0-9]{1,10}',override),'HYDRA_CONFIG_CORE_UID must be a numeric uid')
        core_uid=int(override)
        require(core_uid<=0xFFFFFFFF,'HYDRA_CONFIG_CORE_UID must fit an unsigned 32-bit uid')
    else:
        try: core_uid=pwd.getpwnam('hydra-core').pw_uid
        except KeyError: core_uid=os.getuid()
    directory=pathlib.Path(directory)
    require(not directory.is_symlink(),'Refusing symlink config directory: '+str(directory))
    require(not directory.exists() or directory.is_dir(),'Config output must be a directory: '+str(directory))
    # Set 0700 only on a directory this call creates. An existing directory is
    # the operator's: keep its mode untouched so a review run cannot re-mode a
    # live host directory such as /etc/hydra.
    existed=directory.exists()
    directory.mkdir(parents=True,exist_ok=True,mode=0o700)
    if not existed: os.chmod(directory,0o700)
    files=[('operations.json',operations_config('/usr/local/bin/uv'),0o600),
           ('guard.toml',guard_config(core_uid),0o600),
           ('hydra-core.service',core_unit(core_port,core_mode),0o644),
           ('hydra-guard.service',GUARD_UNIT,0o644),
           ('hydra-exploit.slice',EXPLOIT_SLICE,0o644)]
    created=[];preserved=[]
    for name,content,mode in files:
        (created if write_plain(directory/name,content,mode) else preserved).append(name)
    report('Rendered Hydra configuration in: '+str(directory), '32')
    if created: report('Created: '+', '.join(created))
    if preserved: report('Preserved unchanged: '+', '.join(preserved))


def prepare_uv(directory):
    for path in ['/usr/local/bin/uv','/usr/bin/uv']:
        if os.path.isfile(path): return path,None
    if install_uv!='true':
        report('setup_uv: uv is absent. Install it or select system Python in Settings before running Python jobs.', '31', sys.stderr)
        return '/usr/local/bin/uv',None
    package=directory/'uv.tar.gz';download(uv_url,package)
    require(digest(package)==uv_sha,'uv archive checksum mismatch')
    target=directory/'uv';found=False
    with tarfile.open(package,'r|gz') as archive_file:
        for member in archive_file:
            if member.name=='uv-x86_64-unknown-linux-musl/uv':
                require(member.isfile() and member.size<=100*1024*1024,'Invalid uv binary')
                with archive_file.extractfile(member) as incoming,open(target,'xb') as outgoing: shutil.copyfileobj(incoming,outgoing,65536)
                found=True
    require(found,'uv binary missing from pinned archive');os.chmod(target,0o755)
    return '/usr/local/bin/uv',target


CORE_UNIT_TEMPLATE='''[Unit]
Description=Hydra operations control plane
After=network.target

[Service]
Type=simple
User=hydra-core
Group=hydra-core
SupplementaryGroups=hydra-control
UMask=0077
RuntimeDirectory=hydra-core
RuntimeDirectoryMode=0700
StateDirectory=hydra-core
StateDirectoryMode=0700
ExecStart=/usr/local/bin/hydra-core --guard-socket /run/hydra-guard/guard.sock --database /var/lib/hydra-core/hydra.sqlite3 --key /var/lib/hydra-core/jwt.pem serve --listen 127.0.0.1:{port} --operations /etc/hydra/core-settings/operations.json
Restart=on-failure
RestartSec=1
TimeoutStopSec=10
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/hydra-core /run/hydra-core /etc/hydra/core-settings
LimitNOFILE=4096
TasksMax=128
MemoryMax=1G
# Host-run exploits (Farm) live in their own slice: one runaway script
# exhausts the slice, not the console's cgroup (OOM isolation).
Slice=hydra-exploit.slice

[Install]
WantedBy=multi-user.target
'''
# A systemd slice isolating host-run exploits (Farm) from the console's
# cgroup: one runaway script exhausts the slice, not the Core unit.
EXPLOIT_SLICE = '''[Unit]
Description=Hydra host-run exploit isolation slice
Before=hydra-core.service

[Slice]
TasksMax=128
MemoryMax=1G
CPUQuota=50%
'''

def core_unit(port,mode='full'):
    unit=CORE_UNIT_TEMPLATE.format(port=port)
    # The default unit stays byte-identical to before the mode existed.
    return unit if mode=='full' else unit.replace('serve --listen','serve --mode '+mode+' --listen')

GUARD_UNIT = '''[Unit]
Description=Hydra Guard kernel data plane (capture + inline)
After=network.target hydra-core.service
Wants=hydra-core.service

[Service]
Type=simple
User=root
Group=hydra-control
UMask=077
ExecStart=/usr/local/bin/hydra-guard --config /etc/hydra/guard.toml
Restart=on-failure
RestartSec=2
TimeoutStopSec=15
RuntimeDirectory=hydra-guard
RuntimeDirectoryMode=0750
StateDirectory=hydra-guard
StateDirectoryMode=0700
LimitNOFILE=16384
TasksMax=64
MemoryMax=512M
# Exactly the two capabilities needed to load the object and attach TCX on a
# Linux 6.6+ kernel. Core and the UI never receive these. A memlock limit
# (CAP_SYS_RESOURCE) is only needed if the deployed kernel/limits require it;
# do not add CAP_SYS_ADMIN.
AmbientCapabilities=CAP_BPF CAP_NET_ADMIN
CapabilityBoundingSet=CAP_BPF CAP_NET_ADMIN
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true

[Install]
WantedBy=multi-user.target
'''

def guard_config(core_uid):
    return (
        "# Guard data-plane configuration generated by the installer\n"
        'socket="/run/hydra-guard/guard.sock"\n'
        "socket_mode=0o660\n"
        'state_file="/var/lib/hydra-guard/last-good.json"\n'
        "allowed_core_uid=" + str(core_uid) + "\n"
        "\n"
        "[capture]\n"
        'spool_path="/var/lib/hydra-guard/spool"\n'
        "[capture.python]\n"
        'program_root="/var/lib/hydra-guard/programs"\n'
        "deadline_ms=250\n"
        "\n"
        "# INLINE enforcement on by default so an enforced service works the\n"
        "# moment the install finishes; the guard unit runs as root and the\n"
        "# queue/nft state is created per activation, never globally.\n"
        "[inline]\n"
        "enabled=true\n"
    )
def parse_guard_check(output):
    """Parse `hydra-guard --check`'s machine-readable capability line.

    main.rs prints exactly `kernel_capture=<bool> inline_enforcement=<bool>`
    (lowercase) before any config validation. Returns (capture, inline).
    Missing or mangled features are a hard error, so a binary that was built
    without a feature can never be mistaken for one that has it.
    """
    require(isinstance(output, str), 'hydra-guard --check produced no parsable output')
    match = re.search(
        r'(?m)^\s*kernel_capture\s*=\s*(true|false)\s+inline_enforcement\s*=\s*(true|false)\s*$',
        output)
    require(match is not None,
            'hydra-guard --check did not report kernel_capture/inline_enforcement '
            '(unexpected binary or output format)')
    return match.group(1) == 'true', match.group(2) == 'true'

def create_initial_user():
    # Feed the existing hidden CLI prompt via a PTY. Passwords never enter argv.
    if CREDENTIALS.exists():
        require(CREDENTIALS.stat().st_mode&0o077==0 and not CREDENTIALS.is_symlink(),'Bootstrap credential file must be private')
        credentials=json.loads(CREDENTIALS.read_text());require(credentials['username']==initial_user,'Existing bootstrap credential belongs to another username')
    else:
        import secrets
        credentials={'username':initial_user,'password':secrets.token_urlsafe(24)}
        write_new(CREDENTIALS,json.dumps(credentials)+'\n','root')
    import pty
    child,terminal=pty.fork()
    if child==0:
        arguments=['runuser','-u','hydra-core','--','/usr/local/bin/hydra-core','--database',str(DATA/'hydra.sqlite3'),'--key',str(DATA/'jwt.pem'),'create','user',initial_user]
        os.execvpe(arguments[0],arguments,{'PATH':'/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8'})
    sent=False;received=b'';deadline=time.monotonic()+30;status=None
    try:
        while time.monotonic()<deadline:
            if select.select([terminal],[],[],.05)[0]:
                try: block=os.read(terminal,4096)
                except OSError: block=b''
                received=(received+block)[-8192:]
                if b'Password:' in received and not sent:
                    time.sleep(.1);os.write(terminal,credentials['password'].encode()+b'\n');sent=True
            done,code=os.waitpid(child,os.WNOHANG)
            if done: status=code;break
        if status is None:
            os.kill(child,9);os.waitpid(child,0);raise RuntimeError('CLI bootstrap timed out')
        require(os.waitstatus_to_exitcode(status)==0,'CLI bootstrap failed; installation will be rolled back')
    finally: os.close(terminal)


def console_port(requested, existing):
    # Units are create-only: the preflight, health check and console link
    # must all use the listener that will actually be restarted.
    match=re.search(r'(?:^|\s)--listen[ =]+127\.0\.0\.1:(\d+)(?=[\s;]|$)',existing)
    return int(match[1]) if match else requested


def check_console_port(requested):
    import socket
    unit=pathlib.Path('/etc/systemd/system/hydra-core.service')
    existing=run('systemctl','show','hydra-core','-p','ExecStart','--value',check=False).stdout
    if not existing.strip() and unit.is_file():
        existing=unit.read_text(encoding='utf-8',errors='replace')
    port=console_port(requested,existing)
    if port!=requested:
        report('Keeping the existing Core console port %d. To change it, update --listen in the Core unit.'%port)
    with socket.socket() as probe:
        probe.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
        try:
            probe.bind(('127.0.0.1',port))
        except OSError:
            holder=run('ss','-ltnp','sport = :%d'%port).stdout
            require('"hydra-core"' in holder,
                    'setup_port: Port %d is already in use. Choose another console port, for example --core-port 18080.'%port)
    return port


def install(bundle,directory):
    require(re.fullmatch(r'[A-Za-z0-9_.-]{1,64}',initial_user),'Invalid initial username')
    require(install_uv in {'true','false'},'HYDRA_INSTALL_UV must be true or false')
    # Do not back up the wrong database on a customized existing installation.
    existing=run('systemctl','show','hydra-core','-p','ExecStart','--value',check=False).stdout
    for flag,expected in [('database',str(DATA/'hydra.sqlite3')),('key',str(DATA/'jwt.pem')),('operations',str(ROOT/'core-settings/operations.json'))]:
        match=re.search(r'--'+flag+r'[ =]+([^\s;]+)',existing)
        require(not existing.strip() or (match and match[1]==expected),'Existing custom Core paths require the normal redeploy procedure')
    # Upgrade cleanup: the proxy data plane was removed product-wide. A previous
    # installation must not keep its unit, binary or state; stop, disable and
    # remove them before installing the Core+Guard pair (Review-Focus-3).
    proxy_unit=pathlib.Path('/etc/systemd/system/hydra-proxy.service')
    installed_units=run('systemctl','list-unit-files','--no-legend','hydra-proxy.service',check=False)
    if proxy_unit.is_file() or (installed_units.returncode==0 and installed_units.stdout.strip()):
        run('systemctl','stop','hydra-proxy',check=False)
        run('systemctl','disable','hydra-proxy',check=False)
    uv_path,uv_binary=prepare_uv(directory)
    stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex[:8]
    backup=pathlib.Path('/var/backups/hydra')/stamp;backup.mkdir(parents=True,mode=0o700)
    require((bundle / GUARD).is_file(), 'Build must contain the Guard binary')
    names=['hydra-core','hydra-guard']
    guard_in_bundle = True
    was_active={name:run('systemctl','is-active','--quiet',name,check=False).returncode==0 for name in names}
    was_enabled={name:run('systemctl','is-enabled','--quiet',name,check=False).returncode==0 for name in names}
    files=[pathlib.Path('/usr/local/bin')/name for name in names]+[pathlib.Path('/etc/systemd/system')/(name+'.service') for name in names]+[ROOT/'core-settings/operations.json',ROOT/'tls.key',ROOT/'tls.crt',DATA/'jwt.pem',CREDENTIALS,ROOT/'guard.toml']
    if uv_binary: files.append(pathlib.Path(uv_path))
    saved={}
    for path in files:
        require(not path.is_symlink() and (not path.exists() or path.is_file()),'Expected a regular installation file: '+str(path))
        if path.exists():
            metadata=path.stat();copy=backup/path.relative_to('/');copy.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(path,copy);saved[path]=(copy,metadata.st_uid,metadata.st_gid)
        else: saved[path]=None
    database=DATA/'hydra.sqlite3';had_database=database.exists();database_backed_up=False;changed=False
    require(not database.is_symlink(),'Refusing symlink database')
    try:
        if was_active['hydra-core']: run('systemctl','stop','hydra-core')
        if had_database:
            with sqlite3.connect('file:'+str(database)+'?mode=ro',uri=True) as source,sqlite3.connect(backup/'database.sqlite3') as target: source.backup(target)
            database_backed_up=True
        changed=True
        if run('getent','group','hydra-control',check=False).returncode: run('groupadd','--system','hydra-control')
        for name in names:
            if run('getent','passwd',name,check=False).returncode: run('useradd','--system','--user-group','--groups','hydra-control','--home-dir','/nonexistent','--shell','/usr/sbin/nologin',name)
            owned_dir('/var/lib/'+name,name)
        # The removed plane's service account is deleted with its state.
        if run('getent','passwd','hydra-proxy',check=False).returncode==0:
            run('userdel','hydra-proxy',check=False)
        if not ROOT.exists():
            ROOT.mkdir(parents=True,mode=0o755);os.chmod(ROOT,0o755)
        # Remove the removed plane's unit and state on every reinstall.
        for legacy in [pathlib.Path('/etc/systemd/system/hydra-proxy.service'),ROOT/'proxy.json']:
            if legacy.is_file() or legacy.is_symlink():
                metadata=legacy.stat() if legacy.exists() else None
                if metadata:
                    copy=backup/legacy.relative_to('/');copy.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(legacy,copy)
                legacy.unlink()
        proxy_binary=pathlib.Path('/usr/local/bin/hydra-proxy')
        if proxy_binary.is_file(): proxy_binary.unlink()
        shutil.rmtree(pathlib.Path('/var/lib/hydra-proxy'),ignore_errors=True)
        shutil.rmtree(pathlib.Path('/run/hydra-proxy'),ignore_errors=True)
        owned_dir(ROOT/'core-settings','hydra-core');owned_dir(DATA/'farm-host','hydra-core')
        write_new(ROOT/'core-settings/operations.json',operations_config(uv_path),'hydra-core')
        # Plain HTTP: a leftover TLS pair from an older install is removed.
        for name in ('tls.key','tls.crt'):
            legacy_tls=pathlib.Path(ROOT/name)
            if legacy_tls.exists(): legacy_tls.unlink()
        for name,source in [('hydra-core',CORE),('hydra-guard',GUARD)]:
            target=pathlib.Path('/usr/local/bin')/name;temporary=target.with_name(name+'.install-'+uuid.uuid4().hex)
            try:
                shutil.copyfile(bundle/source,temporary);os.chmod(temporary,0o755);os.replace(temporary,target)
            finally: temporary.unlink(missing_ok=True)
        if uv_binary:
            shutil.copyfile(uv_binary,uv_path);os.chmod(uv_path,0o755)
        # The unit must track this build's ExecStart: an older unit carries
        # removed flags (--origin/--tls-*) that fail Core startup. The unit was
        # backed up above, so an upgrade overwrites it in place.
        core_unit_path=pathlib.Path('/etc/systemd/system/hydra-core.service')
        core_unit_content=core_unit(core_port,core_mode)
        expected=core_unit_content.split('ExecStart=')[1].splitlines()[0]
        if not core_unit_path.exists() or expected not in core_unit_path.read_text(encoding='utf-8',errors='replace'):
            descriptor=os.open(core_unit_path,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o644)
            with os.fdopen(descriptor,'w') as target:
                target.write(core_unit_content)
            report('Core unit written with this build\'s ExecStart.' if core_unit_path.exists() else 'Core unit created.','32')
        else:
            report('Existing Core unit already matches this build; left unchanged.','32')
        write_new('/etc/systemd/system/hydra-guard.service',GUARD_UNIT,'root',0o644)
        write_new('/etc/systemd/system/hydra-exploit.slice',EXPLOIT_SLICE,'root',0o644)
        write_new(str(ROOT/'guard.toml'),guard_config(pwd.getpwnam('hydra-core').pw_uid),'root',0o600)
        # A guard bundle that cannot capture is an install that finishes
        # without a working data plane. Verify the shipped binary before
        # enabling it: --check prints its build capabilities first, then
        # validates the config (which enables inline enforcement). A nonzero
        # exit means the config is invalid or the binary cannot run at all;
        # a parsed `false` feature means the binary was built without it.
        check=run('/usr/local/bin/hydra-guard','--check','--config',str(ROOT/'guard.toml'),check=False)
        require(check.returncode!=-signal.SIGILL, 'setup_cpu: Guard cannot run on this CPU. Use the baseline x86-64 build.')
        capture_ok, inline_ok = parse_guard_check(check.stdout)
        require(capture_ok,'setup_capture: Guard was built without kernel capture support.')
        require(inline_ok,'setup_inline: Guard was built without Inline support.')
        require(check.returncode==0, 'setup_config: Guard rejected /etc/hydra/guard.toml. Check the file with hydra-guard --check.')
        users=0
        if database.exists():
            with sqlite3.connect('file:'+str(database)+'?mode=ro',uri=True) as connection:
                tables={row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                require(not tables or 'users' in tables,'Existing database is not a Hydra database')
                if 'users' in tables: users=connection.execute('SELECT count(*) FROM users').fetchone()[0]
        if not users: create_initial_user()
        run('systemctl','daemon-reload')
        # Farm mode never starts Guard: the binary is still installed and
        # verified above, but its unit is neither enabled nor started. A Guard
        # left running from an earlier full-mode install is stopped here, because
        # nothing would serve its socket.
        enabled_names=[name for name in names if not (core_mode=='farm' and name=='hydra-guard')]
        active_names=[name for name in enabled_names if name=='hydra-core' or core_mode!='farm']
        run('systemctl','daemon-reload')
        run('systemctl','enable',*enabled_names)
        if core_mode=='farm':
            run('systemctl','disable','hydra-guard',check=False)
            run('systemctl','stop','hydra-guard',check=False)
        run('systemctl','restart','hydra-core')
        if core_mode!='farm': run('systemctl','restart','hydra-guard')
        healthy=False
        for attempt in range(60):
            try:
                with urllib.request.urlopen('http://127.0.0.1:%d/'%core_port,timeout=2) as response: page_ok=response.status==200
                healthy=page_ok and all(run('systemctl','is-active','--quiet',name,check=False).returncode==0 for name in active_names)
            except (OSError,urllib.error.URLError): healthy=False
            if healthy: break
            time.sleep(.5)
        require(healthy,'Hydra health checks failed')
        report('Hydra installed. Console: http://localhost:%d (SSH tunnel).'%core_port, '32')
        if core_mode=='farm':
            report('Core runs in Farm-only mode: Farm, flags, submission and settings. Guard is installed but not started.')
        report('Rollback backup: '+str(backup))
        report('Initial credentials: '+str(CREDENTIALS) if not users else 'Existing users and credentials preserved.')
        report('After adding a service, check Services for capture and Inline status. Setup checked the binaries and configuration only.')
    except Exception:
        if not changed:
            if was_active['hydra-core']: run('systemctl','start','hydra-core',check=False)
            raise
        stopped=run('systemctl','stop','hydra-core','hydra-guard',check=False)
        if stopped.returncode and any(run('systemctl','is-active','--quiet',name,check=False).returncode==0 for name in names):
            report('Could not stop Hydra for rollback. Recover manually from: '+str(backup), '31', sys.stderr);raise
        for name in names:
            if not was_enabled[name]: run('systemctl','disable',name,check=False)
        for path,copy in saved.items():
            if path.exists() or path.is_symlink(): path.unlink()
            if copy:
                original,uid,gid=copy;shutil.copy2(original,path);os.chown(path,uid,gid)
        if database_backed_up or not had_database:
            for suffix in ['-wal','-shm']: pathlib.Path(str(database)+suffix).unlink(missing_ok=True)
            if database_backed_up:
                shutil.copyfile(backup/'database.sqlite3',database)
                account=pwd.getpwnam('hydra-core');os.chown(database,account.pw_uid,account.pw_gid);os.chmod(database,0o600)
            else: database.unlink(missing_ok=True)
        run('systemctl','daemon-reload',check=False)
        for name in ['hydra-guard','hydra-core']:
            if name in names and was_active.get(name): run('systemctl','start',name,check=False)
        report('Installation failed; prior binaries/configuration/database restored. Backup: '+str(backup), '31', sys.stderr)
        raise


def interrupted(signum,frame): raise RuntimeError('Installation interrupted')
signal.signal(signal.SIGTERM,interrupted)
signal.signal(signal.SIGINT,interrupted)

if mode=='config':
    # Offline review path: no root, no network, no host mutation.
    try: render_config(output)
    except Exception as error:
        report('Hydra installer: '+str(error), '31', sys.stderr);sys.exit(1)
    sys.exit(0)

try:
    if mode=='install':
        core_port=check_console_port(core_port)
    with tempfile.TemporaryDirectory(prefix='hydra-install-') as temporary:
        directory=pathlib.Path(temporary)
        if source_kind=='s3': bundle=fetch_s3(directory)
        elif source_kind=='github':
            repository=os.environ.get('HYDRA_GITHUB_REPOSITORY','nrf24l01/ad-hydra').strip()
            require(re.fullmatch(r'[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}',repository),'Invalid HYDRA_GITHUB_REPOSITORY; expected owner/name')
            index='https://api.github.com/repos/'+repository+('/releases/tags/'+release_version if release_version else '/releases/latest')
            bundle=fetch_bundle(directory,index)
        elif source_kind=='github-auth':
            token=read_github_token()
            repository=os.environ.get('HYDRA_GITHUB_REPOSITORY','nrf24l01/ad-hydra').strip()
            require(re.fullmatch(r'[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}',repository),'Invalid HYDRA_GITHUB_REPOSITORY; expected owner/name')
            index=os.environ.get('HYDRA_GITHUB_ARTIFACTS_URL') or ('https://api.github.com/repos/'+repository+'/actions/artifacts?per_page=100')
            bundle=fetch_bundle(directory,index,token)
        elif source_kind in {'archive','https'}: bundle=fetch_bundle(directory)
        else: raise RuntimeError('Invalid download source')
        if mode=='download':
            destination=pathlib.Path(output)
            require(not destination.exists(),'Download directory must not exist')
            shutil.copytree(bundle,destination);os.chmod(destination,0o700)
            report('Verified build extracted to: '+str(destination), '32')
        else: install(bundle,directory)
except Exception as error:
    report('Hydra installer: '+str(error), '31', sys.stderr);sys.exit(1)
PY
