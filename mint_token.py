"""给某台设备发一个 API 令牌。

用法：
    python mint_token.py <用户名> [设备名]

例子：
    python mint_token.py baba baba-xiaomi
    python mint_token.py admin my-phone

输出一行令牌，直接填进 App 里。想作废就在数据库里把 api_token.revoked 置 1。
"""

import sys

from app import app, db, User

def main():
    if len(sys.argv) < 2:
        print("用法: python mint_token.py <用户名> [设备名]")
        return 1
    username = sys.argv[1]
    device = sys.argv[2] if len(sys.argv) > 2 else "android"

    with app.app_context():
        user = User.query.filter_by(username=username).first()
        if user is None:
            print(f"没有这个用户: {username}")
            return 1
        mint = app.extensions["hr_api"]["mint"]
        token = mint(user, device)
        print(f"用户: {user.username}（{user.real_name or user.username}）")
        print(f"设备: {device}")
        print(f"令牌: {token}")
        return 0

if __name__ == "__main__":
    sys.exit(main())
