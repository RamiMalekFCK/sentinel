#include <ntddk.h>

#define SENTINEL_DEVICE  L"\\Device\\Sentinel"
#define SENTINEL_SYMLINK L"\\??\\Sentinel"
#define IOCTL_SENTINEL_GET_EVENT \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS)

typedef struct _SENTINEL_EVENT {
    ULONG Type;   
    ULONG Pid;
    ULONG Ppid;
} SENTINEL_EVENT;

VOID ProcessNotify(PEPROCESS, HANDLE pid, PPS_CREATE_NOTIFY_INFO info)
{
    if (info) {
        DbgPrint("Sentinel: START pid=%p ppid=%p image=%wZ\n",
            pid, info->ParentProcessId, info->ImageFileName);
    }
    else {
        DbgPrint("Sentinel: EXIT  pid=%p\n", pid);
    }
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
        if (sp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(SENTINEL_EVENT)) {
            auto* ev = (SENTINEL_EVENT*)Irp->AssociatedIrp.SystemBuffer;
            ev->Type = 99;      
            ev->Pid = 1234;
            ev->Ppid = 4;
            info = sizeof(SENTINEL_EVENT);
            st = STATUS_SUCCESS;
        }
        else {
            st = STATUS_BUFFER_TOO_SMALL;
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

    DbgPrint("Sentinel: loaded, device ready\n");
    return STATUS_SUCCESS;
}