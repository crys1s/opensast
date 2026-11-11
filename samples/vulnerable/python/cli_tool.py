import sys
import tarfile
import tempfile
from Crypto.Cipher import DES

key = b"8bytekey"
cipher = DES.new(key, DES.MODE_ECB)

archive = sys.argv[1]
tarfile.open(archive).extractall("/tmp/out")
tmp = tempfile.mktemp()
target = sys.argv[2]
with open(target, "w") as fh:
    fh.write("x")
