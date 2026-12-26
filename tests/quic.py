"""python3 tests/quic.py folder: the exercise of HTTP/3, and one conversation for each way of speaking QUIC. Called by tests/quic.js"""
import pathlib, subprocess, sys
HERE=pathlib.Path(__file__).parent.parent/'examples'; TO=sys.argv[1]; subprocess.run([sys.executable,str(HERE/'http3.py'),TO],check=True,stdout=subprocess.DEVNULL)
sys.path.insert(0,str(HERE)); from http3 import *; import gen
random.seed(3); W='198.51.100.9'; t=1
def one(name,**k): # the answer is large, to need many packets
    global t; q=Quic(t,'10.0.0.5',W,name,**k); q.ask('GET','/of/'+name,200,b'<p>'+name.encode()+b'</p>'*9000,ct='text/html'); q.ask('POST','/up',201,b'{"ok":1}',up=b'x=1&password=Secret-9'*2000); q.end(); t+=2
for v,ver in (('v1',V.VERSION_1),('v2',V.VERSION_2)):
    for s,su in (('aes128',S.AES_128_GCM_SHA256),('aes256',S.AES_256_GCM_SHA384),('chacha',S.CHACHA20_POLY1305_SHA256)): one(f'{s}.{v}.example.com',ver=ver,suite=su)
one('port.example.com',port=4433); one('agreed.example.com',ver=V.VERSION_1,vers=[V.VERSION_2,V.VERSION_1]); one('retry.example.com',retry=True)
q=Quic(t,'10.0.0.5',W,'raw.example.com',port=8853,alpn='hq-interop'); i=q.e[0].get_next_available_stream_id(); q.e[0].send_stream_data(i,b'GET /raw\r\n',True); q.run(); q.e[1].send_stream_data(i,b'raw answer',True); q.run(); q.end(); t+=2 # not HTTP/3
q=Quic(t,'10.0.0.5',W,'closed.example.com'); q.ask('GET','/a',200,b'{}'); q.end(0x107,who=1); t+=2 # ends with an error of HTTP/3
for x in ('first','second'): # the same two addresses and ports, one connection after the other
    random.seed(8); q=Quic(t,'10.0.0.6',W,x+'.example.com'); q.ask('GET','/'+x,200,b'{}'); q.end(); t+=2
q=Quic(t,'10.0.0.5',W,'keys.example.com')
for n in range(4): q.ask('GET','/k%d'%n,200,b'{}'); q.e[n&1].request_key_update() # each side asks for new keys
q.end(); t+=2; random.seed(4); write(TO,'quic-kinds')
Quic(t,'10.0.0.5',W,'other.example.com'); gen.OUT[:]=[(a,b[:43]+b'\xff\0\0\x1b'+b[47:],n) if b[42]&128 else (a,b,n) for a,b,n in gen.OUT]; write(TO,'quic-other') # an old draft
