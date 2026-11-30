/*
 * ret2shellcode.c —— CTF-Wiki《基础 ROP · ret2shellcode》bamboofox 例题
 *
 * ⚠️ 说明：ctf-challenges 题库里这道题**只给了二进制**，没有 .c 源码。
 *    本文件是按教程的 IDA 反编译片段 + 对原版二进制的反汇编核对后复刻的，
 *    用于阅读题目逻辑。真正的靶机是目录下的编译产物 `ret2shellcode`，
 *    所有地址（0x804a080 等）都以那个二进制为准。
 *
 * 漏洞逻辑：
 *   1. gets(buf1) 不限长度写入栈缓冲区 —— 栈溢出，可覆盖返回地址；
 *   2. 随后 strncpy(buf2, buf1, 100) 把输入的前 100 字节抄到 bss 段的 buf2；
 *   3. 在老内核上 bss 段可执行，于是把 shellcode 放在 buf2 并跳过去即可。
 *
 * 纯本地教学用途，不连接任何真实目标。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

char buf2[100];                 /* ← 位于 .bss，地址 0x0804a080 */

int main(void)
{
    setvbuf(stdout, NULL, 2, 0);        /* 2 = _IONBF，标准输出不缓冲 */
    setvbuf(stdin,  NULL, 1, 0);        /* 1 = _IOLBF，标准输入行缓冲 */

    char buf1[100];                     /* ← 栈上缓冲区，位于 esp+0x1c */

    puts("No system for you this time !!!");
    gets(buf1);                         /* ← 无边界检查，溢出点 */

    strncpy(buf2, buf1, 100);           /* ← 把输入抄进 bss，给 shellcode 找落点 */

    printf("bye bye ~");
    return 0;
}
