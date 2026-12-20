#!/usr/bin/env python3
"""Verifie l'offset buffer -> saved EIP avec un motif cyclique et un core dump."""

from pwn import *

from common import BIN

exe = context.binary = ELF(BIN, checksec=False)

io = process([BIN, cyclic(1100)])
io.wait()

core = io.corefile
eip = core.eip
print(f"    EIP:       {eip:#x}")
print(f"{eip:#x} {cyclic_find(eip)}")
