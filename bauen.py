"""Baut index.html: alle Bilder aus bilder/ mit AES-256-GCM verschlüsselt.
Aufruf: python3 bauen.py   (fragt nach dem Passwort)"""
import base64,getpass,glob,json,os,re,struct,sys,unicodedata
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
ITER=1_000_000
pw=os.environ.get('ALBUM_PW') or getpass.getpass('Passwort: ')
pw='-'.join(re.split(r'[\s\-–]+',unicodedata.normalize('NFC',pw).lower().strip()))
if len(pw)<16: sys.exit('Passwort zu kurz, bitte mindestens vier Wörter.')
imgs=[open(f,'rb').read() for f in ['bilder/cover.jpg']+sorted(glob.glob('bilder/[0-9]*.jpg'))]
head=json.dumps([len(i) for i in imgs]).encode()
salt,iv=os.urandom(16),os.urandom(12)
key=PBKDF2HMAC(hashes.SHA256(),32,salt,ITER).derive(pw.encode())
ct=AESGCM(key).encrypt(iv,struct.pack('>I',len(head))+head+b''.join(imgs),None)
b=lambda x:base64.b64encode(x).decode()
html=open('vorlage.html',encoding='utf-8').read().replace('__DATEN__',json.dumps(dict(iter=ITER,salt=b(salt),iv=b(iv),ct=b(ct))))
open('index.html','w',encoding='utf-8').write(html); print(len(imgs)-1,'Seiten,',len(html)//1024,'KB')
