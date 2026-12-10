#include <ntddk.h>

#define SENTINEL_DEVICE  L"\\Device\\Sentinel"
#define SENTINEL_SYMLINK L"\\??\\Sentinel"
#define IOCTL_SENTINEL_GET_EVENT \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS)

#define MAX_PATH_CHARS 260
#define MAX_CMD_CHARS  512
#define MAX_DATA_CHARS 260
#define MAX_QUEUE      4096
#define SENTINEL_TAG   'tneS'

typedef struct _SENTINEL_EVENT {
    ULONG Type;                    // 1 = start, 2 = exit, 3 = registry set value
    ULONG Pid;                     // typ 3: proces, ktory pisze do rejestru
    ULONG Ppid;                    // typ 3: typ wartosci (REG_SZ = 1)
    WCHAR Image[MAX_PATH_CHARS];   // typ 3: nazwa wartosci
    WCHAR CmdLine[MAX_CMD_CHARS];  // typ 3: sciezka klucza
    WCHAR Data[MAX_DATA_CHARS];    // typ 3: dane (REG_SZ / REG_EXPAND_SZ)
} SENTINEL_EVENT;

typedef struct _EVENT_NODE {
    LIST_ENTRY Link;
    SENTINEL_EVENT Ev;
} EVENT_NODE;

static LIST_ENTRY g_Queue;
static KSPIN_LOCK g_Lock;
static volatile LONG g_Count = 0;
static LARGE_INTEGER g_RegCookie;

// ---------- kolejka ----------

static EVENT_NODE* NewNode(ULONG type, ULONG pid, ULONG ppid)
{
    if (g_Count >= MAX_QUEUE) return nullptr;   // pelna kolejka: gubimy zdarzenie
    // ExAllocatePool2 zeruje pamiec
    auto* n = (EVENT_NODE*)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(EVENT_NODE), SENTINEL_TAG);
    if (!n) return nullptr;
    n->Ev.Type = type;
    n->Ev.Pid = pid;
    n->Ev.Ppid = ppid;
    return n;
}

static VOID Push(EVENT_NODE* n)
{
    KIRQL irql;
    KeAcquireSpinLock(&g_Lock, &irql);
    InsertTailList(&g_Queue, &n->Link);
    InterlockedIncrement(&g_Count);
    KeReleaseSpinLock(&g_Lock, irql);
}

static VOID CopyStr(WCHAR* dst, ULONG maxChars, PCUNICODE_STRING src)
{
    dst[0] = L'\0';
    if (!src || !src->Buffer) return;
    ULONG chars = src->Length / sizeof(WCHAR);
    if (chars > maxChars - 1) chars = maxChars - 1;
    RtlCopyMemory(dst, src->Buffer, chars * sizeof(WCHAR));
    dst[chars] = L'\0';
}

// ---------- procesy ----------

static VOID EnqueueProcess(ULONG type, HANDLE pid, HANDLE ppid,
    PCUNICODE_STRING image, PCUNICODE_STRING cmd)
{
    auto* n = NewNode(type, (ULONG)(ULONG_PTR)pid, (ULONG)(ULONG_PTR)ppid);
    if (!n) return;
    CopyStr(n->Ev.Image, MAX_PATH_CHARS, image);
    CopyStr(n->Ev.CmdLine, MAX_CMD_CHARS, cmd);
    Push(n);
}

VOID ProcessNotify(PEPROCESS, HANDLE pid, PPS_CREATE_NOTIFY_INFO info)
{
    if (info) EnqueueProcess(1, pid, info->ParentProcessId, info->ImageFileName, info->CommandLine);
    else      EnqueueProcess(2, pid, nullptr, nullptr, nullptr);
}

// ---------- rejestr ----------

// wzorce podajemy WIELKIMI literami
static BOOLEAN ContainsI(PCUNICODE_STRING s, PCWSTR pat)
{
    ULONG plen = 0;
    while (pat[plen]) plen++;
    ULONG n = s->Length / sizeof(WCHAR);
    if (plen == 0 || n < plen) return FALSE;
    for (ULONG i = 0; i + plen <= n; i++) {
        ULONG j = 0;
        while (j < plen && RtlUpcaseUnicodeChar(s->Buffer[i + j]) == pat[j]) j++;
        if (j == plen) return TRUE;
    }
    return FALSE;
}

static BOOLEAN IsInterestingKey(PCUNICODE_STRING key)
{
    return ContainsI(key, L"\\CURRENTVERSION\\RUN") ||
        ContainsI(key, L"\\CURRENTVERSION\\WINLOGON") ||
        ContainsI(key, L"\\IMAGE FILE EXECUTION OPTIONS\\");
}

static VOID CopyRegData(WCHAR* dst, ULONG maxChars, ULONG type, PVOID data, ULONG size)
{
    dst[0] = L'\0';
    if (!data || size < sizeof(WCHAR)) return;
    if (type != REG_SZ && type != REG_EXPAND_SZ) return;
    ULONG chars = size / sizeof(WCHAR);
    if (chars > maxChars - 1) chars = maxChars - 1;
    __try {
        // wskaznik moze pochodzic z trybu uzytkownika, wiec kopiujemy w __try
        RtlCopyMemory(dst, data, chars * sizeof(WCHAR));
    }
    __except (EXCEPTION_EXECUTE_HANDLER) {
        dst[0] = L'\0';
        return;
    }
    dst[chars] = L'\0';
}

NTSTATUS RegCallback(PVOID, PVOID arg1, PVOID arg2)
{
    if ((REG_NOTIFY_CLASS)(ULONG_PTR)arg1 != RegNtPreSetValueKey)
        return STATUS_SUCCESS;

    auto* info = (PREG_SET_VALUE_KEY_INFORMATION)arg2;
    PCUNICODE_STRING keyName = nullptr;
    if (!NT_SUCCESS(CmCallbackGetKeyObjectIDEx(&g_RegCookie, info->Object, nullptr, &keyName, 0)))
        return STATUS_SUCCESS;

    if (IsInterestingKey(keyName)) {
        auto* n = NewNode(3, (ULONG)(ULONG_PTR)PsGetCurrentProcessId(), info->Type);
        if (n) {
            CopyStr(n->Ev.CmdLine, MAX_CMD_CHARS, keyName);
            CopyStr(n->Ev.Image, MAX_PATH_CHARS, info->ValueName);
            CopyRegData(n->Ev.Data, MAX_DATA_CHARS, info->Type, info->Data, info->DataSize);
            Push(n);
        }
    }

    CmCallbackReleaseKeyObjectIDEx(keyName);
    return STATUS_SUCCESS;   // tylko obserwujemy, niczego nie blokujemy
}

// ---------- urzadzenie ----------

NTSTATUS DispatchCreateClose(PDEVICE_OBJECT, PIRP Irp)
{
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

NTSTATUS DispatchControl(PDEVICE_OBJECT, PIRP Irp)
{
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS st = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR info = 0;

    if (sp->Parameters.DeviceIoControl.IoControlCode == IOCTL_SENTINEL_GET_EVENT) {
        if (sp->Parameters.DeviceIoControl.OutputBufferLength < sizeof(SENTINEL_EVENT)) {
            st = STATUS_BUFFER_TOO_SMALL;
        }
        else {
            EVENT_NODE* n = nullptr;
            KIRQL irql;
            KeAcquireSpinLock(&g_Lock, &irql);
            if (!IsListEmpty(&g_Queue)) {
                n = CONTAINING_RECORD(RemoveHeadList(&g_Queue), EVENT_NODE, Link);
                InterlockedDecrement(&g_Count);
            }
            KeReleaseSpinLock(&g_Lock, irql);

            if (n) {
                RtlCopyMemory(Irp->AssociatedIrp.SystemBuffer, &n->Ev, sizeof(SENTINEL_EVENT));
                ExFreePoolWithTag(n, SENTINEL_TAG);
                info = sizeof(SENTINEL_EVENT);
                st = STATUS_SUCCESS;
            }
            else {
                st = STATUS_NO_MORE_ENTRIES;
            }
        }
    }

    Irp->IoStatus.Status = st;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return st;
}

VOID SentinelUnload(PDRIVER_OBJECT DriverObject)
{
    CmUnRegisterCallback(g_RegCookie);
    PsSetCreateProcessNotifyRoutineEx(ProcessNotify, TRUE);

    while (!IsListEmpty(&g_Queue)) {
        auto* n = CONTAINING_RECORD(RemoveHeadList(&g_Queue), EVENT_NODE, Link);
        ExFreePoolWithTag(n, SENTINEL_TAG);
    }

    UNICODE_STRING link = RTL_CONSTANT_STRING(SENTINEL_SYMLINK);
    IoDeleteSymbolicLink(&link);
    IoDeleteDevice(DriverObject->DeviceObject);
    DbgPrint("Sentinel: unloaded\n");
}

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING)
{
    UNICODE_STRING dev = RTL_CONSTANT_STRING(SENTINEL_DEVICE);
    UNICODE_STRING link = RTL_CONSTANT_STRING(SENTINEL_SYMLINK);
    UNICODE_STRING altitude = RTL_CONSTANT_STRING(L"385201"); // testowa wysokosc
    PDEVICE_OBJECT device = nullptr;

    InitializeListHead(&g_Queue);
    KeInitializeSpinLock(&g_Lock);

    NTSTATUS st = IoCreateDevice(DriverObject, 0, &dev, FILE_DEVICE_UNKNOWN,
        FILE_DEVICE_SECURE_OPEN, FALSE, &device);
    if (!NT_SUCCESS(st)) return st;

    st = IoCreateSymbolicLink(&link, &dev);
    if (!NT_SUCCESS(st)) { IoDeleteDevice(device); return st; }

    DriverObject->MajorFunction[IRP_MJ_CREATE] = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = DispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = DispatchControl;
    DriverObject->DriverUnload = SentinelUnload;

    st = PsSetCreateProcessNotifyRoutineEx(ProcessNotify, FALSE);
    if (!NT_SUCCESS(st)) {
        IoDeleteSymbolicLink(&link);
        IoDeleteDevice(device);
        return st;
    }

    st = CmRegisterCallbackEx(RegCallback, &altitude, DriverObject, nullptr, &g_RegCookie, nullptr);
    if (!NT_SUCCESS(st)) {
        PsSetCreateProcessNotifyRoutineEx(ProcessNotify, TRUE);
        IoDeleteSymbolicLink(&link);
        IoDeleteDevice(device);
        return st;
    }

    DbgPrint("Sentinel: loaded, process + registry monitoring\n");
    return STATUS_SUCCESS;
}