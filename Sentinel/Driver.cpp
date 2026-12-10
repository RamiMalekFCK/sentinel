#include <ntddk.h>

#define SENTINEL_DEVICE  L"\\Device\\Sentinel"
#define SENTINEL_SYMLINK L"\\??\\Sentinel"
#define IOCTL_SENTINEL_GET_EVENT \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS)

#define MAX_PATH_CHARS 260
#define MAX_CMD_CHARS  512
#define MAX_QUEUE      4096
#define SENTINEL_TAG   'tneS'

typedef struct _SENTINEL_EVENT {
    ULONG Type;                   // 1 = start, 2 = exit
    ULONG Pid;
    ULONG Ppid;
    WCHAR Image[MAX_PATH_CHARS];  // pusta przy EXIT
    WCHAR CmdLine[MAX_CMD_CHARS]; // pusta przy EXIT
} SENTINEL_EVENT;

typedef struct _EVENT_NODE {
    LIST_ENTRY Link;
    SENTINEL_EVENT Ev;
} EVENT_NODE;

static LIST_ENTRY g_Queue;
static KSPIN_LOCK g_Lock;
static volatile LONG g_Count = 0;

static VOID CopyStr(WCHAR* dst, ULONG maxChars, PCUNICODE_STRING src)
{
    dst[0] = L'\0';
    if (!src || !src->Buffer) return;
    ULONG chars = src->Length / sizeof(WCHAR);
    if (chars > maxChars - 1) chars = maxChars - 1;
    RtlCopyMemory(dst, src->Buffer, chars * sizeof(WCHAR));
    dst[chars] = L'\0';
}

static VOID Enqueue(ULONG type, HANDLE pid, HANDLE ppid,
    PCUNICODE_STRING image, PCUNICODE_STRING cmd)
{
    if (g_Count >= MAX_QUEUE) return;

    auto* n = (EVENT_NODE*)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(EVENT_NODE), SENTINEL_TAG);
    if (!n) return;

    n->Ev.Type = type;
    n->Ev.Pid = (ULONG)(ULONG_PTR)pid;
    n->Ev.Ppid = (ULONG)(ULONG_PTR)ppid;
    CopyStr(n->Ev.Image, MAX_PATH_CHARS, image);
    CopyStr(n->Ev.CmdLine, MAX_CMD_CHARS, cmd);

    KIRQL irql;
    KeAcquireSpinLock(&g_Lock, &irql);
    InsertTailList(&g_Queue, &n->Link);
    InterlockedIncrement(&g_Count);
    KeReleaseSpinLock(&g_Lock, irql);
}

VOID ProcessNotify(PEPROCESS, HANDLE pid, PPS_CREATE_NOTIFY_INFO info)
{
    if (info) Enqueue(1, pid, info->ParentProcessId, info->ImageFileName, info->CommandLine);
    else      Enqueue(2, pid, nullptr, nullptr, nullptr);
}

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

    DbgPrint("Sentinel: loaded, queue ready (cmdline)\n");
    return STATUS_SUCCESS;
}