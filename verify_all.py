#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
answer/verify_all.py —— 四道题的统一自检

做法：把 pwntools 的 interactive() 换成"发几条命令、收全部输出"，
      然后在各题目录里 import 对应的 exploit 并调用 main()，
      验证的就是**交付的那份脚本本身**，而不是另写一遍的复制品。
"""

import importlib.util
import os
import pathlib
import sys
import time

from pwn import context
import pwnlib.tubes.tube as tube_mod

ROOT = pathlib.Path(__file__).resolve().parent
RESULTS = []
LAST = {}          # fake_interactive 把 tube 和结果放这里


def fake_interactive(self, *a, **k):
    """替换 p.interactive()：自动敲命令、收回显，用来判定是否真的拿到 shell。

    注意要稍等一下再发命令：靶机的 stdin 是行缓冲的，gets 会把管道里
    已经到达的数据一次性读进 stdio 缓冲。如果命令发得太早，会被 gets
    的读缓冲吞掉，/bin/sh 起来后看不到任何输入，直接退出了。
    """
    time.sleep(0.4)
    try:
        self.sendline(b'echo __MARK__; id; pwd; exit')
        out = self.recvall(timeout=8).decode(errors='replace')
    except Exception as e:                       # noqa: BLE001
        out = '<recvall 异常: %s>' % e
    LAST['out'] = out
    LAST['ok'] = ('__MARK__' in out) and ('uid=' in out)


tube_mod.tube.interactive = fake_interactive


def run(name, rel_path):
    context.log_level = 'error'
    path = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)

    old = os.getcwd()
    os.chdir(path.parent)                        # exploit 里用的是 './ret2text' 这种相对路径
    print('=' * 70)
    print('题目:', rel_path)
    try:
        spec.loader.exec_module(mod)
        LAST.clear()
        mod.main()
        ok = LAST.get('ok', False)
        out = LAST.get('out', '')
    except Exception as e:                       # noqa: BLE001
        print('  ✗ 运行异常:', type(e).__name__, e)
        ok, out = False, ''
    finally:
        os.chdir(old)

    print('  回显:', ' | '.join(l.strip() for l in out.splitlines() if l.strip())[:260])
    print('  判定:', '✓ PASS' if ok else '✗ FAIL')
    RESULTS.append((rel_path, ok))


if __name__ == '__main__':
    run('e01', '01-ret2text/exploit_ret2text.py')
    run('e02', '02-ret2shellcode/exploit_ret2shellcode.py')
    run('e03', '03-ret2syscall/exploit_ret2syscall.py')
    run('e04', '04-ret2libc1/exploit_ret2libc1.py')
    run('e05', '05-ret2csu/exploit_ret2csu.py')

    print()
    print('=' * 70)
    passed = sum(1 for _, ok in RESULTS if ok)
    for path, ok in RESULTS:
        print(('  ✓ ' if ok else '  ✗ ') + path)
    print('\n合计: %d/%d' % (passed, len(RESULTS)))
    sys.exit(0 if passed == len(RESULTS) else 1)
