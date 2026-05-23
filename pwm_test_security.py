#!/usr/bin/env python3
import argparse
import sqlite3
import hashlib
import hmac
import os
import sys
import getpass
import json
import base64
import secrets
import string
from pathlib import Path

DB_PATH = Path('/tmp/test_pwm_security.db')
PBKDF2_ITERATIONS = 1000
SALT_LEN = 16
NONCE_LEN = 16
KEY_LEN = 32
HMAC_LEN = 32


def derive_key(password: bytes, salt: bytes, iterations: int = PBKDF2_ITERATIONS) -> bytes:
    return hashlib.pbkdf2_hmac('sha256', password, salt, iterations, dklen=KEY_LEN)


def encrypt(plaintext: bytes, key: bytes) -> bytes:
    nonce = os.urandom(NONCE_LEN)
    keystream = b''
    counter = 0
    while len(keystream) < len(plaintext):
        counter_bytes = counter.to_bytes(8, 'big')
        block = hashlib.sha256(nonce + counter_bytes + key).digest()
        keystream += block
        counter += 1
    keystream = keystream[:len(plaintext)]
    ciphertext = bytes(a ^ b for a, b in zip(plaintext, keystream))
    mac = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
    return nonce + ciphertext + mac


def decrypt(encrypted: bytes, key: bytes) -> bytes:
    nonce = encrypted[:NONCE_LEN]
    mac = encrypted[-HMAC_LEN:]
    ciphertext = encrypted[NONCE_LEN:-HMAC_LEN]
    expected_mac = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected_mac):
        raise ValueError("加密数据已损坏或密钥错误")
    keystream = b''
    counter = 0
    while len(keystream) < len(ciphertext):
        counter_bytes = counter.to_bytes(8, 'big')
        block = hashlib.sha256(nonce + counter_bytes + key).digest()
        keystream += block
        counter += 1
    keystream = keystream[:len(ciphertext)]
    plaintext = bytes(a ^ b for a, b in zip(ciphertext, keystream))
    return plaintext


def init_db(conn: sqlite3.Connection):
    c = conn.cursor()
    c.execute('''
        CREATE TABLE IF NOT EXISTS master (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            salt BLOB NOT NULL,
            hash BLOB NOT NULL,
            iterations INTEGER NOT NULL
        )
    ''')
    c.execute('''
        CREATE TABLE IF NOT EXISTS passwords (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            service TEXT UNIQUE NOT NULL,
            username TEXT NOT NULL,
            encrypted_data BLOB NOT NULL,
            salt BLOB NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    conn.commit()


def setup_master_password(conn: sqlite3.Connection) -> bytes:
    while True:
        pwd1 = getpass.getpass("设置主密码: ")
        pwd2 = getpass.getpass("再次输入主密码: ")
        if pwd1 != pwd2:
            print("两次输入不一致，请重试。")
            continue
        if len(pwd1) < 6:
            print("主密码至少需要6个字符。")
            continue
        break
    password = pwd1.encode('utf-8')
    salt = os.urandom(SALT_LEN)
    key = derive_key(password, salt)
    master_hash = hashlib.sha256(key).digest()
    c = conn.cursor()
    c.execute(
        'INSERT INTO master (id, salt, hash, iterations) VALUES (1, ?, ?, ?)',
        (salt, master_hash, PBKDF2_ITERATIONS)
    )
    conn.commit()
    print("主密码设置成功！")
    return key


def verify_master_password(conn: sqlite3.Connection) -> bytes:
    c = conn.cursor()
    c.execute('SELECT salt, hash, iterations FROM master WHERE id = 1')
    row = c.fetchone()
    if not row:
        return setup_master_password(conn)
    salt, stored_hash, iterations = row
    for attempt in range(3):
        password = getpass.getpass("输入主密码: ").encode('utf-8')
        key = derive_key(password, salt, iterations)
        key_hash = hashlib.sha256(key).digest()
        if hmac.compare_digest(key_hash, stored_hash):
            return key
        print(f"密码错误，还剩 {2 - attempt} 次机会。")
    print("验证失败，退出。")
    sys.exit(1)


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    init_db(conn)
    return conn


def cmd_add(args, master_key: bytes):
    conn = get_connection()
    c = conn.cursor()
    c.execute('SELECT id FROM passwords WHERE service = ?', (args.service,))
    if c.fetchone():
        print(f"服务 '{args.service}' 已存在，使用 update 或先删除。")
        return
    if args.password:
        password = args.password
    else:
        password = getpass.getpass(f"输入 {args.service} 的密码: ")
    if not password:
        print("密码不能为空。")
        return
    salt = os.urandom(SALT_LEN)
    item_key = derive_key(master_key, salt)
    encrypted_data = encrypt(password.encode('utf-8'), item_key)
    c.execute(
        'INSERT INTO passwords (service, username, encrypted_data, salt) VALUES (?, ?, ?, ?)',
        (args.service, args.username, encrypted_data, salt)
    )
    conn.commit()
    conn.close()
    print(f"已添加账号: {args.service} ({args.username})")


def cmd_get(args, master_key: bytes):
    conn = get_connection()
    c = conn.cursor()
    c.execute('SELECT username, encrypted_data, salt FROM passwords WHERE service = ?', (args.service,))
    row = c.fetchone()
    conn.close()
    if not row:
        print(f"未找到服务: {args.service}")
        return
    username, encrypted_data, salt = row
    item_key = derive_key(master_key, salt)
    try:
        password = decrypt(encrypted_data, item_key).decode('utf-8')
    except ValueError as e:
        print(f"解密失败: {e}")
        return
    print(f"服务: {args.service}")
    print(f"用户名: {username}")
    print(f"密码: {password}")


def cmd_list(args, master_key: bytes):
    conn = get_connection()
    c = conn.cursor()
    c.execute('SELECT service, username, created_at FROM passwords ORDER BY service')
    rows = c.fetchall()
    conn.close()
    if not rows:
        print("没有保存的账号。")
        return
    print(f"{'服务':<20} {'用户名':<30} {'创建时间':<20}")
    print("-" * 70)
    for service, username, created_at in rows:
        print(f"{service:<20} {username:<30} {created_at:<20}")


def cmd_delete(args, master_key: bytes):
    conn = get_connection()
    c = conn.cursor()
    c.execute('SELECT id FROM passwords WHERE service = ?', (args.service,))
    if not c.fetchone():
        print(f"未找到服务: {args.service}")
        return
    confirm = input(f"确认删除 {args.service}? (y/N): ").lower()
    if confirm != 'y':
        print("已取消。")
        return
    c.execute('DELETE FROM passwords WHERE service = ?', (args.service,))
    conn.commit()
    conn.close()
    print(f"已删除: {args.service}")


def generate_password(length: int, include_symbols: bool = True) -> str:
    chars = string.ascii_letters + string.digits
    if include_symbols:
        chars += string.punctuation
    while True:
        password = ''.join(secrets.choice(chars) for _ in range(length))
        has_upper = any(c.isupper() for c in password)
        has_lower = any(c.islower() for c in password)
        has_digit = any(c.isdigit() for c in password)
        has_symbol = (not include_symbols) or any(c in string.punctuation for c in password)
        if has_upper and has_lower and has_digit and has_symbol:
            return password


def cmd_gen(args, master_key: bytes):
    password = generate_password(args.length, args.symbols)
    print(f"生成的密码: {password}")
    if args.save:
        service = args.service
        username = args.username
        if not service or not username:
            print("保存需要提供 --service 和 --username 参数。")
            return
        conn = get_connection()
        c = conn.cursor()
        c.execute('SELECT id FROM passwords WHERE service = ?', (service,))
        if c.fetchone():
            print(f"服务 '{service}' 已存在。")
            conn.close()
            return
        salt = os.urandom(SALT_LEN)
        item_key = derive_key(master_key, salt)
        encrypted_data = encrypt(password.encode('utf-8'), item_key)
        c.execute(
            'INSERT INTO passwords (service, username, encrypted_data, salt) VALUES (?, ?, ?, ?)',
            (service, username, encrypted_data, salt)
        )
        conn.commit()
        conn.close()
        print(f"已保存账号: {service} ({username})")


def cmd_export(args, master_key: bytes):
    conn = get_connection()
    c = conn.cursor()
    c.execute('SELECT service, username, encrypted_data, salt FROM passwords ORDER BY service')
    rows = c.fetchall()
    conn.close()
    data = []
    for service, username, encrypted_data, salt in rows:
        data.append({
            'service': service,
            'username': username,
            'encrypted_data': base64.b64encode(encrypted_data).decode('ascii'),
            'salt': base64.b64encode(salt).decode('ascii'),
        })
    export_data = {
        'version': 1,
        'master_salt': None,
        'entries': data,
    }
    conn = get_connection()
    c = conn.cursor()
    c.execute('SELECT salt FROM master WHERE id = 1')
    master_salt = c.fetchone()
    conn.close()
    if master_salt:
        export_data['master_salt'] = base64.b64encode(master_salt[0]).decode('ascii')
    plaintext = json.dumps(export_data, indent=2).encode('utf-8')
    export_salt = os.urandom(SALT_LEN)
    export_key = derive_key(master_key, export_salt)
    encrypted = encrypt(plaintext, export_key)
    out_path = Path(args.out)
    out_path.write_bytes(export_salt + encrypted)
    print(f"已导出加密备份到: {out_path}")
    print(f"请妥善保管您的主密码，没有主密码无法恢复备份！")
    print(f"导出salt: {export_salt.hex()}")


def cmd_import(args, master_key: bytes):
    in_path = Path(args.input)
    if not in_path.exists():
        print(f"文件不存在: {in_path}")
        return
    data = in_path.read_bytes()
    if len(data) < SALT_LEN + NONCE_LEN + HMAC_LEN + 1:
        print("备份文件格式错误")
        return
    export_salt = data[:SALT_LEN]
    encrypted = data[SALT_LEN:]
    print(f"读取到导出salt: {export_salt.hex()}")
    export_key = derive_key(master_key, export_salt)
    try:
        plaintext = decrypt(encrypted, export_key)
    except ValueError as e:
        print(f"解密失败: {e}")
        return
    try:
        import_data = json.loads(plaintext.decode('utf-8'))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        print(f"解析备份数据失败: {e}")
        return
    if import_data.get('version') != 1:
        print(f"不支持的备份版本: {import_data.get('version')}")
        return
    entries = import_data.get('entries', [])
    if not entries:
        print("备份中没有数据")
        return
    conn = get_connection()
    c = conn.cursor()
    imported = 0
    skipped = 0
    for entry in entries:
        service = entry.get('service')
        username = entry.get('username')
        encrypted_data_b64 = entry.get('encrypted_data')
        salt_b64 = entry.get('salt')
        if not all([service, username, encrypted_data_b64, salt_b64]):
            print(f"跳过无效条目: {entry}")
            skipped += 1
            continue
        c.execute('SELECT id FROM passwords WHERE service = ?', (service,))
        if c.fetchone():
            print(f"跳过已存在的服务: {service}")
            skipped += 1
            continue
        encrypted_data = base64.b64decode(encrypted_data_b64)
        salt = base64.b64decode(salt_b64)
        c.execute(
            'INSERT INTO passwords (service, username, encrypted_data, salt) VALUES (?, ?, ?, ?)',
            (service, username, encrypted_data, salt)
        )
        imported += 1
        print(f"已导入: {service} ({username})")
    conn.commit()
    conn.close()
    print(f"\n导入完成: 成功 {imported} 条，跳过 {skipped} 条")


def main():
    parser = argparse.ArgumentParser(description='命令行密码管理器')
    subparsers = parser.add_subparsers(dest='command', required=True)

    p_add = subparsers.add_parser('add', help='添加密码')
    p_add.add_argument('service', help='服务名称')
    p_add.add_argument('--username', required=True, help='用户名/邮箱')
    p_add.add_argument('--password', help='密码（不推荐，建议用交互式输入）')

    p_get = subparsers.add_parser('get', help='获取密码')
    p_get.add_argument('service', help='服务名称')

    subparsers.add_parser('list', help='列出所有账号')

    p_delete = subparsers.add_parser('delete', help='删除账号')
    p_delete.add_argument('service', help='服务名称')

    p_gen = subparsers.add_parser('gen', help='生成随机密码')
    p_gen.add_argument('--length', type=int, default=16, help='密码长度（默认16）')
    p_gen.add_argument('--symbols', action='store_true', default=True, help='包含特殊字符')
    p_gen.add_argument('--no-symbols', dest='symbols', action='store_false', help='不包含特殊字符')
    p_gen.add_argument('--save', action='store_true', help='生成后直接保存')
    p_gen.add_argument('--service', help='保存时的服务名称')
    p_gen.add_argument('--username', help='保存时的用户名')

    p_export = subparsers.add_parser('export', help='导出加密备份')
    p_export.add_argument('--out', default='backup.enc', help='输出文件路径')

    p_import = subparsers.add_parser('import', help='从加密备份恢复')
    p_import.add_argument('--input', required=True, help='备份文件路径')

    args = parser.parse_args()

    if not DB_PATH.exists() and args.command not in ['add', 'gen', 'import']:
        if args.command == 'list':
            print("没有保存的账号。")
            return
        elif args.command == 'export':
            print("数据库不存在，无法导出。")
            return

    conn = get_connection()
    master_key = verify_master_password(conn)
    conn.close()

    if args.command == 'add':
        cmd_add(args, master_key)
    elif args.command == 'get':
        cmd_get(args, master_key)
    elif args.command == 'list':
        cmd_list(args, master_key)
    elif args.command == 'delete':
        cmd_delete(args, master_key)
    elif args.command == 'gen':
        cmd_gen(args, master_key)
    elif args.command == 'export':
        cmd_export(args, master_key)
    elif args.command == 'import':
        cmd_import(args, master_key)


if __name__ == '__main__':
    main()
