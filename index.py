import json
import hashlib
import base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

TOKEN = "7dHLYUayTyKGYUSw"
ENCODING_AES_KEY = "mU6VpfWvFdrIrFNoKvwqRRXTvVfM0KKh9v7A2Nqgn68"

def decrypt_echostr(encrypted_echostr):
    """解密企业微信的echostr"""
    try:
        ciphertext = base64.b64decode(encrypted_echostr)
        key = base64.b64decode(ENCODING_AES_KEY + '=')

        cipher = Cipher(algorithms.AES(key), modes.CBC(key[:16]), backend=default_backend())
        decryptor = cipher.decryptor()
        decrypted = decryptor.update(ciphertext) + decryptor.finalize()

        pad = decrypted[-1]
        if pad >= 1 and pad <= 32:
            decrypted = decrypted[:-pad]

        result = decrypted.decode('utf-8')
        msg = result[20:]
        return msg
    except Exception as e:
        print(f"解密异常: {e}")
        return encrypted_echostr

def verify_signature(signature, timestamp, nonce, echostr):
    """验证企业微信签名"""
    tmp_list = [TOKEN, timestamp, nonce, echostr]
    tmp_list.sort()
    tmp_str = ''.join(tmp_list)
    sha1 = hashlib.sha1()
    sha1.update(tmp_str.encode('utf-8'))
    hash_str = sha1.hexdigest()
    print(f"签名验证: 计算={hash_str}, 接收={signature}, 匹配={hash_str == signature}")
    return hash_str == signature

def handler(req, resp):
    """Vercel Python函数入口"""
    # 获取查询参数
    params = {}
    if req.query:
        for key in ['msg_signature', 'timestamp', 'nonce', 'echostr']:
            values = req.query.get_all(key)
            if values:
                params[key] = values[0]

    method = req.method
    path = req.path

    print(f"收到请求: method={method}, path={path}")
    print(f"查询参数: {params}")

    # HEAD请求
    if method == 'HEAD':
        resp.status = 200
        return

    # POST请求
    if method == 'POST':
        resp.status = 200
        resp.text = 'success'
        return

    # GET请求 - URL验证
    if method == 'GET':
        # 无参数
        if not params:
            resp.status = 200
            resp.text = '企业微信Webhook服务运行正常'
            return

        # 获取参数
        signature = params.get('msg_signature', '')
        timestamp = params.get('timestamp', '')
        nonce = params.get('nonce', '')
        encrypted_echostr = params.get('echostr', '')

        print(f"signature={signature}, timestamp={timestamp}, nonce={nonce}, echostr={encrypted_echostr[:20]}...")

        # 验证签名
        if not verify_signature(signature, timestamp, nonce, encrypted_echostr):
            print("❌ 签名验证失败")
            resp.status = 400
            resp.text = '签名验证失败'
            return

        # 解密echostr
        decrypted_echostr = decrypt_echostr(encrypted_echostr)
        print(f"解密后的echostr: {decrypted_echostr}")

        print("✅ 验证成功，返回解密后的echostr")
        resp.status = 200
        resp.text = decrypted_echostr
        return

    resp.status = 200
    resp.text = 'ok'
