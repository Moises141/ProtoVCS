# For https-check.sh: a TLS front end on 4556 and a forward proxy on 4557,
# both leading to the server on 4555.
import socket, ssl, sys, threading
W=sys.argv[1]
def pipe(a,b):
    try:
        while d:=a.recv(65536): b.sendall(d)
    except OSError: pass
    for s in (a,b):
        try: s.shutdown(socket.SHUT_RDWR)
        except OSError: pass
def serve(port, ctx):
    l=socket.create_server(('127.0.0.1',port))
    while True:
        c,_=l.accept()
        try:
            if ctx: c=ctx.wrap_socket(c,server_side=True)
        except (ssl.SSLError,OSError): continue
        u=socket.create_connection(('127.0.0.1',4555))
        threading.Thread(target=pipe,args=(c,u),daemon=True).start()
        threading.Thread(target=pipe,args=(u,c),daemon=True).start()
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(W+'/leaf.pem',W+'/leaf.key')
threading.Thread(target=serve,args=(4556,ctx),daemon=True).start()
serve(4557,None)
