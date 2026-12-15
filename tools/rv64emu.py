"""Minimal RV64IM emulator for ZAILGO mirror/torus binaries.
Supports the instruction subset used by the stripped static binaries:
RV64I base + M (mul/mulw/remw/divw...), ecall read/write/exit only.
Memory: flat dict of segments loaded from ELF program headers + stack.
Trace: optional PC trace and syscall log for debugging exit paths."""
import struct

M64 = (1 << 64) - 1

def sext(x, bits):
    return x - (1 << bits) if x >> (bits - 1) else x

class RV64:
    def __init__(self, elf_bytes, stdin=b"", trace=False):
        self.mem = {}
        self.stdin = stdin
        self.stdin_pos = 0
        self.stdout = bytearray()
        self.trace = trace
        self.trace_log = []
        self.exit_code = None
        self.regs = [0] * 32
        self.load_elf(elf_bytes)
        self.regs[2] = 0x7FF00000  # sp
        self.pc = self.entry

    def load_elf(self, data):
        assert data[:4] == b"\x7fELF" and data[4] == 2
        self.entry = struct.unpack("<Q", data[24:32])[0]
        phoff = struct.unpack("<Q", data[32:40])[0]
        phentsize, phnum = struct.unpack("<HH", data[54:58])
        for i in range(phnum):
            off = phoff + i * phentsize
            p_type, p_flags = struct.unpack("<II", data[off:off+8])
            p_offset, p_vaddr, p_paddr, p_filesz, p_memsz = struct.unpack("<QQQQQ", data[off+8:off+48])
            if p_type != 1:
                continue
            seg = bytearray(p_memsz)
            seg[:p_filesz] = data[p_offset:p_offset+p_filesz]
            self.mem[p_vaddr] = seg

    def read_mem(self, addr, size):
        for base, seg in self.mem.items():
            if base <= addr < base + len(seg):
                off = addr - base
                return int.from_bytes(seg[off:off+size], "little")
        if 0x7FF00000 - 0x100000 <= addr < 0x7FF00000:
            return int.from_bytes(self.stack_read(addr, size), "little")
        raise MemoryError(f"read unmapped {addr:#x}")

    def stack_read(self, addr, size):
        base = 0x7FE00000
        if not hasattr(self, "stack"):
            self.stack = bytearray(0x100000)
        return self.stack[addr-base:addr-base+size]

    def write_mem(self, addr, size, value):
        data = (value & ((1 << (8*size)) - 1)).to_bytes(size, "little")
        for base, seg in self.mem.items():
            if base <= addr < base + len(seg):
                off = addr - base
                seg[off:off+size] = data
                return
        if 0x7FE00000 <= addr < 0x7FF00000:
            if not hasattr(self, "stack"):
                self.stack = bytearray(0x100000)
            off = addr - 0x7FE00000
            self.stack[off:off+size] = data
            return
        raise MemoryError(f"write unmapped {addr:#x}")

    def read_bytes(self, addr, size):
        out = bytearray()
        for i in range(size):
            out.append(self.read_mem(addr + i, 1))
        return bytes(out)

    def write_bytes(self, addr, data):
        for i, b in enumerate(data):
            self.write_mem(addr + i, 1, b)

    def syscall(self):
        a7 = self.regs[17]
        a0, a1, a2 = self.regs[10], self.regs[11], self.regs[12]
        if self.trace:
            self.trace_log.append(f"ecall a7={a7} a0={a0} a1={a1:#x} a2={a2}")
        if a7 == 63:  # read
            n = min(a2, len(self.stdin) - self.stdin_pos)
            if n > 0:
                self.write_bytes(a1, self.stdin[self.stdin_pos:self.stdin_pos+n])
                self.stdin_pos += n
            self.regs[10] = n
        elif a7 == 64:  # write
            data = self.read_bytes(a1, a2)
            self.stdout += data
            self.regs[10] = a2
        elif a7 in (93, 94):  # exit / exit_group
            self.exit_code = a0 & 0xFF
        else:
            raise RuntimeError(f"unsupported syscall {a7}")

    def step(self):
        insn = self.read_mem(self.pc, 4)
        pc = self.pc
        if self.trace:
            self.trace_log.append(f"{pc:#x}: {insn:08x}")
        opcode = insn & 0x7F
        rd = (insn >> 7) & 0x1F
        funct3 = (insn >> 12) & 0x7
        rs1 = (insn >> 15) & 0x1F
        rs2 = (insn >> 20) & 0x1F
        funct7 = (insn >> 25) & 0x7F
        imm_i = sext(insn >> 20, 12)
        imm_s = sext(((insn >> 25) << 5) | ((insn >> 7) & 0x1F), 12)
        imm_b = sext((((insn >> 31) & 1) << 12) | (((insn >> 7) & 1) << 11) |
                     (((insn >> 25) & 0x3F) << 5) | (((insn >> 8) & 0xF) << 1), 13)
        imm_u = insn & 0xFFFFF000
        imm_j = sext((((insn >> 31) & 1) << 20) | (((insn >> 12) & 0xFF) << 12) |
                     (((insn >> 20) & 1) << 11) | (((insn >> 21) & 0x3FF) << 1), 21)
        R = self.regs
        def setrd(v):
            if rd != 0:
                R[rd] = v & M64
        def s64(v):
            return v - (1 << 64) if v >> 63 else v
        def s32(v):
            v &= 0xFFFFFFFF
            return v - (1 << 32) if v >> 31 else v
        next_pc = pc + 4
        if opcode == 0x37:  # LUI
            setrd(sext(imm_u, 32))
        elif opcode == 0x17:  # AUIPC
            setrd(pc + sext(imm_u, 32))
        elif opcode == 0x6F:  # JAL
            setrd(pc + 4)
            next_pc = pc + imm_j
        elif opcode == 0x67:  # JALR
            target = (R[rs1] + imm_i) & ~1
            setrd(pc + 4)
            next_pc = target
        elif opcode == 0x63:  # branches
            a, b = R[rs1], R[rs2]
            take = {
                0: a == b, 1: a != b,
                4: s64(a) < s64(b), 5: s64(a) >= s64(b),
                6: a < b, 7: a >= b,
            }[funct3]
            if take:
                next_pc = pc + imm_b
        elif opcode == 0x03:  # loads
            addr = (R[rs1] + imm_i) & M64
            if funct3 == 0:
                v = sext(self.read_mem(addr, 1), 8)
            elif funct3 == 1:
                v = sext(self.read_mem(addr, 2), 16)
            elif funct3 == 2:
                v = sext(self.read_mem(addr, 4), 32)
            elif funct3 == 3:
                v = self.read_mem(addr, 8)
            elif funct3 == 4:
                v = self.read_mem(addr, 1)
            elif funct3 == 5:
                v = self.read_mem(addr, 2)
            elif funct3 == 6:
                v = self.read_mem(addr, 4)
            else:
                raise RuntimeError(f"bad load funct3 {funct3}")
            setrd(v)
        elif opcode == 0x23:  # stores
            addr = (R[rs1] + imm_s) & M64
            size = {0: 1, 1: 2, 2: 4, 3: 8}[funct3]
            self.write_mem(addr, size, R[rs2])
        elif opcode == 0x13:  # OP-IMM
            a = R[rs1]
            shamt = (insn >> 20) & 0x3F
            if funct3 == 0:
                v = a + imm_i
            elif funct3 == 2:
                v = 1 if s64(a) < imm_i else 0
            elif funct3 == 3:
                v = 1 if a < (imm_i & M64) else 0
            elif funct3 == 4:
                v = a ^ (imm_i & M64)
            elif funct3 == 6:
                v = a | (imm_i & M64)
            elif funct3 == 7:
                v = a & (imm_i & M64)
            elif funct3 == 1:
                v = a << shamt
            elif funct3 == 5:
                if funct7 == 0x20:
                    v = s64(a) >> shamt
                else:
                    v = a >> shamt
            setrd(v)
        elif opcode == 0x1B:  # OP-IMM-32
            a = R[rs1] & 0xFFFFFFFF
            shamt = (insn >> 20) & 0x1F
            if funct3 == 0:
                v = sext((a + imm_i) & 0xFFFFFFFF, 32)
            elif funct3 == 1:
                v = sext((a << shamt) & 0xFFFFFFFF, 32)
            elif funct3 == 5:
                if funct7 == 0x20:
                    v = sext((s32(a) >> shamt) & 0xFFFFFFFF, 32)
                else:
                    v = sext((a >> shamt) & 0xFFFFFFFF, 32)
            else:
                raise RuntimeError(f"bad op-imm-32 funct3 {funct3}")
            setrd(v)
        elif opcode == 0x33:  # OP
            a, b = R[rs1], R[rs2]
            if funct7 == 1:  # M extension
                if funct3 == 0:
                    v = a * b
                elif funct3 == 1:
                    v = (s64(a) * s64(b)) >> 64
                elif funct3 == 2:
                    v = (s64(a) * b) >> 64
                elif funct3 == 3:
                    v = (a * b) >> 64
                elif funct3 == 4:
                    v = -1 if b == 0 else int(s64(a) / s64(b)) if not (s64(a) == -(1 << 63) and s64(b) == -1) else s64(a)
                elif funct3 == 5:
                    v = M64 if b == 0 else a // b
                elif funct3 == 6:
                    if b == 0:
                        v = a
                    elif s64(a) == -(1 << 63) and s64(b) == -1:
                        v = 0
                    else:
                        v = s64(a) - int(s64(a) / s64(b)) * s64(b)
                elif funct3 == 7:
                    v = a if b == 0 else a % b
                setrd(v)
            else:
                if funct3 == 0:
                    v = a - b if funct7 == 0x20 else a + b
                elif funct3 == 1:
                    v = a << (b & 0x3F)
                elif funct3 == 2:
                    v = 1 if s64(a) < s64(b) else 0
                elif funct3 == 3:
                    v = 1 if a < b else 0
                elif funct3 == 4:
                    v = a ^ b
                elif funct3 == 5:
                    v = (s64(a) >> (b & 0x3F)) if funct7 == 0x20 else a >> (b & 0x3F)
                elif funct3 == 6:
                    v = a | b
                elif funct3 == 7:
                    v = a & b
                setrd(v)
        elif opcode == 0x3B:  # OP-32
            a, b = R[rs1] & 0xFFFFFFFF, R[rs2] & 0xFFFFFFFF
            if funct7 == 1:
                if funct3 == 0:
                    v = sext((a * b) & 0xFFFFFFFF, 32)
                elif funct3 == 4:
                    v = sext((-1 if b == 0 else int(s32(a) / s32(b))) & 0xFFFFFFFF, 32)
                elif funct3 == 5:
                    v = sext((0xFFFFFFFF if b == 0 else a // b) & 0xFFFFFFFF, 32)
                elif funct3 == 6:
                    v = sext((a if b == 0 else s32(a) - int(s32(a) / s32(b)) * s32(b)) & 0xFFFFFFFF, 32)
                elif funct3 == 7:
                    v = sext((a if b == 0 else a % b) & 0xFFFFFFFF, 32)
                else:
                    raise RuntimeError(f"bad op-32 M funct3 {funct3}")
            else:
                if funct3 == 0:
                    v = sext(((a - b) if funct7 == 0x20 else (a + b)) & 0xFFFFFFFF, 32)
                elif funct3 == 1:
                    v = sext((a << (b & 0x1F)) & 0xFFFFFFFF, 32)
                elif funct3 == 5:
                    v = sext(((s32(a) >> (b & 0x1F)) if funct7 == 0x20 else (a >> (b & 0x1F))) & 0xFFFFFFFF, 32)
                else:
                    raise RuntimeError(f"bad op-32 funct3 {funct3}")
            setrd(v)
        elif opcode == 0x73:  # SYSTEM
            if insn == 0x00000073:
                self.syscall()
            else:
                raise RuntimeError(f"bad system insn {insn:08x}")
        elif opcode == 0x0F:  # FENCE: nop
            pass
        else:
            raise RuntimeError(f"bad opcode {opcode:#x} at {pc:#x} insn {insn:08x}")
        self.pc = next_pc & M64
        self.regs[0] = 0

    def run(self, max_steps=200_000_000):
        steps = 0
        while self.exit_code is None:
            self.step()
            steps += 1
            if steps > max_steps:
                raise RuntimeError("step limit exceeded")
        return self.exit_code, bytes(self.stdout)

def run_binary(path, stdin, trace=False, max_steps=200_000_000):
    import pathlib
    data = pathlib.Path(path).read_bytes()
    vm = RV64(data, stdin=stdin, trace=trace)
    code, out = vm.run(max_steps=max_steps)
    return code, out, vm
