#include <ntddk.h>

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

VOID SentinelUnload(PDRIVER_OBJECT)
{
    PsSetCreateProcessNotifyRoutineEx(ProcessNotify, TRUE);
    DbgPrint("Sentinel: unloaded\n");
}

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING)
{
    DriverObject->DriverUnload = SentinelUnload;
    NTSTATUS st = PsSetCreateProcessNotifyRoutineEx(ProcessNotify, FALSE);
    DbgPrint("Sentinel: loaded, status=0x%X\n", st);
    return st;
}