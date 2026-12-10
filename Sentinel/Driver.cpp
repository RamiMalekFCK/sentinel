#include <ntddk.h>

VOID SentinelUnload(PDRIVER_OBJECT)
{
    DbgPrint("Sentinel: unloaded\n");
}

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING)
{
    DriverObject->DriverUnload = SentinelUnload;
    DbgPrint("Sentinel: loaded\n");
    return STATUS_SUCCESS;
}