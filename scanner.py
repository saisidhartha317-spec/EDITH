"""Conservative non-invasive HTTP security inspection."""
import ipaddress, socket, time
from urllib.parse import urlparse, urlunparse
import requests
from requests.exceptions import RequestException
UA = 'EDITH-AcademicSecurityInspector/1.0 (+authorized non-invasive assessment)'
MAX_BYTES = 512 * 1024

class ScanError(ValueError): pass

def validate_target(raw):
    if not isinstance(raw, str) or len(raw) > 2048: raise ScanError('Enter a valid HTTP or HTTPS URL.')
    p = urlparse(raw.strip())
    if p.scheme not in ('http','https') or not p.hostname or p.username or p.password: raise ScanError('Only valid HTTP/HTTPS URLs without embedded credentials are allowed.')
    if p.port and not (1 <= p.port <= 65535): raise ScanError('Invalid destination port.')
    host = p.hostname.rstrip('.').lower()
    if host in ('localhost','localhost.localdomain','metadata.google.internal') or host.endswith('.localhost') or host.endswith('.local'):
        raise ScanError('Local and metadata destinations are blocked.')
    try:
        ip = ipaddress.ip_address(host)
        if not ip.is_global: raise ScanError('Private, loopback, link-local, and reserved IP addresses are blocked.')
        addresses = [ip]
    except ValueError:
        try: addresses = [ipaddress.ip_address(x[4][0]) for x in socket.getaddrinfo(host, p.port or (443 if p.scheme=='https' else 80), type=socket.SOCK_STREAM)]
        except (OSError, ValueError): raise ScanError('Target hostname could not be resolved.')
        if not addresses: raise ScanError('Target hostname could not be resolved.')
        if any(not a.is_global for a in addresses): raise ScanError('Hostnames resolving to private or restricted addresses are blocked.')
    return urlunparse((p.scheme, p.netloc, p.path or '/', p.params, p.query, ''))

def safe_get(url):
    # Recheck immediately before the request; every redirect is disabled.
    url = validate_target(url)
    try:
        r = requests.get(url, headers={'User-Agent':UA, 'Range':'bytes=0-0'}, timeout=(3,6), allow_redirects=False, stream=True, verify=True)
        r.raw.read(MAX_BYTES + 1)
        return r
    except RequestException as e: raise ScanError('Target request failed or timed out. Check the URL and try again.') from e

def scan_target(url, profile='quick'):
    started=time.time(); findings=[]; observations=[]
    try: response=safe_get(url)
    except ScanError: raise
    headers={k.lower():v for k,v in response.headers.items()}
    status=response.status_code
    if status in (301,302,303,307,308):
        location=response.headers.get('Location','')
        findings.append(finding('Redirect observed','Informational',f'Target returned a redirect ({status}); EDITH did not follow it. Destination: {location[:200]}','Review the redirect destination and ensure it uses HTTPS and remains within the authorized scope.'))
        response.close()
        return {'status_code':status,'final_url':url,'duration_seconds':round(time.time()-started,2),'findings':findings,'checks_passed':0,'observations':['Redirect was not followed to prevent scope escape.']}
    checks={'Content-Security-Policy':'content-security-policy','X-Content-Type-Options':'x-content-type-options','X-Frame-Options':'x-frame-options'}
    if url.startswith('https://'): checks['Strict-Transport-Security']='strict-transport-security'
    for label,key in checks.items():
        if key in headers: observations.append(label+' present')
        else: findings.append(finding('Missing '+label,'Low',f'The response did not include {label}. This is an informational configuration observation, not proof of an exploitable vulnerability.',f'Assess whether {label} is appropriate and configure it consistently where applicable.'))
    cookies=response.headers.get('Set-Cookie','')
    if cookies:
        low=cookies.lower()
        for attr in ['secure','httponly','samesite']:
            if attr not in low: findings.append(finding('Cookie attribute not observed: '+attr.title(),'Informational','A Set-Cookie response did not visibly include the '+attr.title()+' attribute. Cookie scope and application context were not assessed.','Set Secure for HTTPS cookies, HttpOnly for session cookies, and an appropriate SameSite policy.'))
        else: pass
        if all(x in low for x in ('secure','httponly','samesite')): observations.append('Common cookie attributes observed')
    else: observations.append('No Set-Cookie header observed in inspected response')
    server=response.headers.get('Server')
    if server: findings.append(finding('Server header disclosed','Informational','The response exposes Server: '+server[:120]+'. This alone does not establish a vulnerability.','Consider minimizing unnecessary version or implementation detail in public response headers.'))
    if 'https://' in url and 'strict-transport-security' in headers: observations.append('HSTS observed over HTTPS')
    if response.url != url: observations.append('Response URL differed from requested URL; redirects were disabled')
    response.close()
    return {'status_code':status,'final_url':url,'duration_seconds':round(time.time()-started,2),'findings':findings,'checks_passed':max(0,len(checks)-sum(1 for f in findings if f['title'].startswith('Missing'))),'observations':observations,'tls_checked':url.startswith('https://')}

def finding(title,severity,description,remediation): return {'title':title,'severity':severity,'description':description,'remediation':remediation,'evidence':'Observed in HTTP response headers.','verification_status':'Unverified'}
