import ctypes
from ctypes import wintypes
from uuid import UUID


class _AudioGuid(ctypes.Structure):
    _fields_ = [
        ("data1", ctypes.c_uint32),
        ("data2", ctypes.c_uint16),
        ("data3", ctypes.c_uint16),
        ("data4", ctypes.c_ubyte * 8),
    ]


_AUDIO_CLSID_ENUMERATOR = _AudioGuid.from_buffer_copy(UUID("bcde0395-e52f-467c-8e3d-c4579291692e").bytes_le)
_AUDIO_IID_ENUMERATOR = _AudioGuid.from_buffer_copy(UUID("a95664d2-9614-4f35-a746-de8db63617e6").bytes_le)
_AUDIO_IID_MANAGER2 = _AudioGuid.from_buffer_copy(UUID("77aa99a0-1bd6-484f-8bc7-2c654c9a9b6f").bytes_le)
_AUDIO_IID_SESSION2 = _AudioGuid.from_buffer_copy(UUID("bfb7ff88-7239-4fc9-8fa2-07c950be9c6d").bytes_le)
_AUDIO_IID_SIMPLE_VOLUME = _AudioGuid.from_buffer_copy(UUID("87ce5498-68d6-44e5-9215-6da47ef883d8").bytes_le)
_AUDIO_IID_METER = _AudioGuid.from_buffer_copy(UUID("c02216f6-8c67-4b5b-9d00-d008e73e0064").bytes_le)
_AUDIO_GUID_REF = ctypes.POINTER(_AudioGuid)
_AUDIO_COM_POINTER = ctypes.c_void_p
_AUDIO_COM_OUTPUT = ctypes.POINTER(_AUDIO_COM_POINTER)
_AUDIO_HRESULT = ctypes.c_int32
_AUDIO_CLSCTX_ALL = 23


class _AudioApiError(OSError):
    pass


def _audio_check_hresult(status, action):
    if status < 0:
        raise _AudioApiError(f"{action} (HRESULT 0x{status & 0xFFFFFFFF:08X})")
    return status


class _AudioComInterface:
    def __init__(self, pointer):
        if not pointer:
            raise _AudioApiError("Windows Core Audio returned a null COM interface")
        self.pointer = pointer
        self.vtable = ctypes.cast(pointer, ctypes.POINTER(_AUDIO_COM_OUTPUT)).contents

    def __enter__(self):
        return self

    def __exit__(self, *_exception):
        release = ctypes.WINFUNCTYPE(wintypes.ULONG, _AUDIO_COM_POINTER)(self.vtable[2])
        release(self.pointer)

    def call(self, slot, action, types, *args):
        method = ctypes.WINFUNCTYPE(_AUDIO_HRESULT, _AUDIO_COM_POINTER, *types)(self.vtable[slot])
        return _audio_check_hresult(method(self.pointer, *args), action)

    def interface(self, slot, action, types=(), *args):
        pointer = _AUDIO_COM_POINTER()
        self.call(slot, action, (*types, _AUDIO_COM_OUTPUT), *args, ctypes.byref(pointer))
        return _AudioComInterface(pointer)

    def query(self, guid):
        return self.interface(0, "QueryInterface", (_AUDIO_GUID_REF,), ctypes.byref(guid))


def _audio_set_session_mute(session, pid, mute):
    with session.query(_AUDIO_IID_SESSION2) as session2:
        session_pid = wintypes.DWORD()
        status = session2.call(
            14, "GetProcessId", (ctypes.POINTER(wintypes.DWORD),), ctypes.byref(session_pid)
        )
        # A positive status means the audio session has multiple owners.
        if status != 0 or session_pid.value != pid:
            return 0
        with session2.query(_AUDIO_IID_SIMPLE_VOLUME) as volume:
            volume.call(5, "SetMute", (wintypes.BOOL, _AUDIO_GUID_REF), mute, None)
        return 1


def _audio_session_process(session):
    state = ctypes.c_int()
    session.call(3, "GetState", (ctypes.POINTER(ctypes.c_int),), ctypes.byref(state))
    if state.value != 1:  # AudioSessionStateActive
        return None

    with session.query(_AUDIO_IID_SESSION2) as session2:
        pid = wintypes.DWORD()
        status = session2.call(14, "GetProcessId", (ctypes.POINTER(wintypes.DWORD),), ctypes.byref(pid))
    if not pid.value:
        return None

    # Some sessions expose no peak meter. The active stream still provides an identity clue.
    peak = ctypes.c_float()
    try:
        with session.query(_AUDIO_IID_METER) as meter:
            meter.call(3, "GetPeakValue", (ctypes.POINTER(ctypes.c_float),), ctypes.byref(peak))
    except _AudioApiError:
        return pid.value, None, status != 0
    level = peak.value if 0 <= peak.value <= 1 else None
    return pid.value, level, status != 0


def _audio_visit_device_sessions(device, observe, results, errors):
    with device.interface(
        3, "IMMDevice.Activate", (_AUDIO_GUID_REF, wintypes.DWORD, ctypes.c_void_p),
        ctypes.byref(_AUDIO_IID_MANAGER2), _AUDIO_CLSCTX_ALL, None,
    ) as manager:
        with manager.interface(5, "GetSessionEnumerator") as sessions:
            count = ctypes.c_int()
            sessions.call(3, "IAudioSessionEnumerator.GetCount", (ctypes.POINTER(ctypes.c_int),), ctypes.byref(count))
            for index in range(count.value):
                try:
                    with sessions.interface(4, "GetSession", (ctypes.c_int,), index) as session:
                        result = observe(session)
                        if result:
                            results.append(result)
                except _AudioApiError as error:
                    errors.append(error)


def _audio_visit_sessions(observe):
    ole32 = ctypes.WinDLL("ole32")
    ole32.CoInitializeEx.argtypes = (ctypes.c_void_p, wintypes.DWORD)
    ole32.CoInitializeEx.restype = _AUDIO_HRESULT
    ole32.CoCreateInstance.argtypes = (
        _AUDIO_GUID_REF, ctypes.c_void_p, wintypes.DWORD, _AUDIO_GUID_REF, _AUDIO_COM_OUTPUT,
    )
    ole32.CoCreateInstance.restype = _AUDIO_HRESULT
    ole32.CoUninitialize.argtypes = ()
    ole32.CoUninitialize.restype = None

    initialized = ole32.CoInitializeEx(None, 0)  # COINIT_MULTITHREADED
    # Tk or another library can already have initialized this thread as STA.
    if initialized & 0xFFFFFFFF != 0x80010106:  # RPC_E_CHANGED_MODE
        _audio_check_hresult(initialized, "CoInitializeEx")

    try:
        pointer = _AUDIO_COM_POINTER()
        _audio_check_hresult(
            ole32.CoCreateInstance(
                ctypes.byref(_AUDIO_CLSID_ENUMERATOR), None, _AUDIO_CLSCTX_ALL,
                ctypes.byref(_AUDIO_IID_ENUMERATOR), ctypes.byref(pointer),
            ),
            "CoCreateInstance",
        )
        errors = []
        results = []
        with _AudioComInterface(pointer) as enumerator:
            # eRender = 0, DEVICE_STATE_ACTIVE = 1
            with enumerator.interface(3, "EnumAudioEndpoints", (ctypes.c_int, wintypes.DWORD), 0, 1) as devices:
                count = wintypes.UINT()
                devices.call(3, "IMMDeviceCollection.GetCount", (ctypes.POINTER(wintypes.UINT),), ctypes.byref(count))
                for index in range(count.value):
                    try:
                        with devices.interface(4, "IMMDeviceCollection.Item", (wintypes.UINT,), index) as device:
                            _audio_visit_device_sessions(device, observe, results, errors)
                    except _AudioApiError as error:
                        errors.append(error)
        if not results and errors:
            raise errors[0]
        return results
    finally:
        if initialized >= 0:
            ole32.CoUninitialize()


def set_process_mute(pid: int, mute: bool) -> int:
    """Set the mute state of the PID's existing single-process playback sessions."""
    if not isinstance(pid, int) or isinstance(pid, bool) or not 0 < pid <= 0xFFFFFFFF:
        raise ValueError("Expected a valid Windows process ID")
    return sum(_audio_visit_sessions(lambda session: _audio_set_session_mute(session, pid, bool(mute))))


def list_audio_processes():
    """Return (PID, measured peak or None, shared session) for active playback."""
    processes = {}
    for pid, peak, shared in _audio_visit_sessions(_audio_session_process):
        previous_peak, previous_shared = processes.get(pid, (None, False))
        if peak is None or (previous_peak is not None and previous_peak > peak):
            peak = previous_peak
        processes[pid] = peak, shared or previous_shared
    return [(pid, peak, shared) for pid, (peak, shared) in sorted(processes.items())]
