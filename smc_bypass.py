import ctypes
import struct
import time

iokit = ctypes.cdll.LoadLibrary("/System/Library/Frameworks/IOKit.framework/IOKit")

kIOMainPortDefault = 0
KERNEL_INDEX_SMC = 2
SMC_CMD_READ_KEYINFO = 9
SMC_CMD_READ_BYTES = 5
SMC_CMD_WRITE_BYTES = 6


class SMCVersion(ctypes.Structure):
    _fields_ = [
        ("major", ctypes.c_uint8),
        ("minor", ctypes.c_uint8),
        ("build", ctypes.c_uint8),
        ("reserved", ctypes.c_uint8),
        ("release", ctypes.c_uint16),
    ]


class SMCPLimitData(ctypes.Structure):
    _fields_ = [
        ("version", ctypes.c_uint16),
        ("length", ctypes.c_uint16),
        ("cpuPLimit", ctypes.c_uint32),
        ("gpuPLimit", ctypes.c_uint32),
        ("memPLimit", ctypes.c_uint32),
    ]


class SMCKeyInfoData(ctypes.Structure):
    _fields_ = [
        ("dataSize", ctypes.c_uint32),
        ("dataType", ctypes.c_uint32),
        ("dataAttributes", ctypes.c_uint8),
    ]


class SMCKeyData(ctypes.Structure):
    _fields_ = [
        ("key", ctypes.c_uint32),
        ("vers", SMCVersion),
        ("pLimitData", SMCPLimitData),
        ("keyInfo", SMCKeyInfoData),
        ("result", ctypes.c_uint8),
        ("status", ctypes.c_uint8),
        ("data8", ctypes.c_uint8),
        ("data32", ctypes.c_uint32),
        ("bytes", ctypes.c_uint8 * 32),
    ]


iokit.IOServiceMatching.restype = ctypes.c_void_p
iokit.IOServiceMatching.argtypes = [ctypes.c_char_p]
iokit.IOServiceGetMatchingService.restype = ctypes.c_uint
iokit.IOServiceGetMatchingService.argtypes = [ctypes.c_uint, ctypes.c_void_p]
iokit.IOServiceOpen.restype = ctypes.c_int
iokit.IOServiceOpen.argtypes = [
    ctypes.c_uint,
    ctypes.c_void_p,
    ctypes.c_uint,
    ctypes.POINTER(ctypes.c_uint),
]
iokit.IOServiceClose.restype = ctypes.c_int
iokit.IOServiceClose.argtypes = [ctypes.c_uint]
iokit.IOObjectRelease.restype = ctypes.c_int
iokit.IOObjectRelease.argtypes = [ctypes.c_uint]
iokit.IOConnectCallStructMethod.restype = ctypes.c_int
iokit.IOConnectCallStructMethod.argtypes = [
    ctypes.c_uint,
    ctypes.c_uint,
    ctypes.POINTER(SMCKeyData),
    ctypes.c_size_t,
    ctypes.POINTER(SMCKeyData),
    ctypes.POINTER(ctypes.c_size_t),
]


def str_to_fourcc(key: str) -> int:
    return struct.unpack(">I", key.ljust(4).encode("ascii"))[0]


def fourcc_to_str(val: int) -> str:
    return struct.pack(">I", val).decode("ascii", errors="replace")


class SMCConnection:
    def __init__(self):
        service = iokit.IOServiceGetMatchingService(
            kIOMainPortDefault, iokit.IOServiceMatching(b"AppleSMC")
        )
        if not service:
            raise RuntimeError("AppleSMC service not found")
        self.conn = ctypes.c_uint(0)
        task = ctypes.c_void_p.in_dll(iokit, "mach_task_self_")
        kr = iokit.IOServiceOpen(service, task, 0, ctypes.byref(self.conn))
        iokit.IOObjectRelease(service)
        if kr != 0:
            raise RuntimeError(f"IOServiceOpen failed: {hex(kr)}")

    def close(self):
        if self.conn.value:
            iokit.IOServiceClose(self.conn)

    def _call(self, inp: SMCKeyData) -> SMCKeyData:
        out = SMCKeyData()
        out_size = ctypes.c_size_t(ctypes.sizeof(out))
        kr = iokit.IOConnectCallStructMethod(
            self.conn,
            KERNEL_INDEX_SMC,
            ctypes.byref(inp),
            ctypes.sizeof(inp),
            ctypes.byref(out),
            ctypes.byref(out_size),
        )
        if kr != 0:
            raise RuntimeError(f"IOConnectCallStructMethod failed: {hex(kr)}")
        return out

    def get_key_info(self, key: str) -> tuple[int, str]:
        inp = SMCKeyData()
        inp.key = str_to_fourcc(key)
        inp.data8 = SMC_CMD_READ_KEYINFO
        out = self._call(inp)
        return out.keyInfo.dataSize, fourcc_to_str(out.keyInfo.dataType)

    def read_key(self, key: str) -> tuple[str, bytes]:
        size, dtype = self.get_key_info(key)
        inp = SMCKeyData()
        inp.key = str_to_fourcc(key)
        inp.keyInfo.dataSize = size
        inp.data8 = SMC_CMD_READ_BYTES
        out = self._call(inp)
        return dtype, bytes(out.bytes[:size])

    def write_key(self, key: str, raw_bytes: bytes):
        size, _ = self.get_key_info(key)
        if len(raw_bytes) != size:
            raise ValueError(f"Key {key} expects {size} bytes, got {len(raw_bytes)}")
        inp = SMCKeyData()
        inp.key = str_to_fourcc(key)
        inp.keyInfo.dataSize = size
        inp.data8 = SMC_CMD_WRITE_BYTES
        for i, b in enumerate(raw_bytes):
            inp.bytes[i] = b
        out = self._call(inp)
        if out.result != 0:
            raise RuntimeError(f"SMC rejected write to {key} (result={hex(out.result)})")

    def get_fan_count(self) -> int:
        _, raw = self.read_key("FNum")
        return raw[0]

    def read_rpm(self, fan_index: int, key_suffix: str) -> float:
        dtype, raw = self.read_key(f"F{fan_index}{key_suffix}")
        if dtype == "flt ":
            return struct.unpack("<f", raw)[0]
        elif dtype == "fpe2":
            return struct.unpack(">H", raw)[0] / 4.0
        return 0.0

    def force_fan_rpm(self, target_rpm: float):
        count = self.get_fan_count()
        mask = 0
        for i in range(count):
            dtype, _ = self.read_key(f"F{i}Tg")
            payload = (
                struct.pack("<f", float(target_rpm))
                if dtype == "flt "
                else struct.pack(">H", int(target_rpm * 4))
            )

            # Attempt to override F{i}Mx ceiling first (ignored if read-only in firmware)
            try:
                self.write_key(f"F{i}Mx", payload)
            except Exception:
                pass

            if dtype == "flt ":
                try:
                    self.write_key("Ftst", b"\x01")
                except Exception:
                    pass
                self.write_key(f"F{i}Md", b"\x01")
                self.write_key(f"F{i}Tg", payload)
            elif dtype == "fpe2":
                mask |= 1 << i
                self.write_key("FS! ", struct.pack(">H", mask))
                self.write_key(f"F{i}Tg", payload)

    def restore_all_auto(self):
        count = self.get_fan_count()
        for i in range(count):
            dtype, _ = self.read_key(f"F{i}Tg")
            if dtype == "flt ":
                self.write_key(f"F{i}Md", b"\x00")
            elif dtype == "fpe2":
                self.write_key("FS! ", b"\x00\x00")
        try:
            self.write_key("Ftst", b"\x00")
        except Exception:
            pass


if __name__ == "__main__":
    TARGET_RPM = 7400.0
    smc = SMCConnection()
    try:
        smc.force_fan_rpm(TARGET_RPM)
        print(f"Forcing target={TARGET_RPM:.0f} RPM (F0Mx now={smc.read_rpm(0, 'Mx'):.0f}). Press Ctrl+C to stop...")
        while True:
            time.sleep(2)
            smc.force_fan_rpm(TARGET_RPM)
            actual = [
                f"Fan {i}: actual={smc.read_rpm(i, 'Ac'):.0f} / target={smc.read_rpm(i, 'Tg'):.0f} RPM"
                for i in range(smc.get_fan_count())
            ]
            print(" -> ".join(actual))
    except KeyboardInterrupt:
        print("\nStopping...")
    finally:
        print("Restoring automatic fan control...")
        smc.restore_all_auto()
        smc.close()
