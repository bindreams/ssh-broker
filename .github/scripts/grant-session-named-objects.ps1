# Let every account make named kernel objects in the session this script runs in, as `\BaseNamedObjects`, the
# directory of session 0 where sshd starts shells, lets them. CI only.
#
# The prompt tests' consoles, and the shells they lead to, run in the runner's session: Secondary Logon starts a child
# in its caller's. An interactive session's `\Sessions\<n>\BaseNamedObjects` gives other accounts query and traverse
# only, and their processes can then make no named object, under `Global\` neither; adding create-object alone is not
# enough. PSReadLine fails at every prompt without its history mutex. This gives Everyone there what it has on
# `\BaseNamedObjects`. Session 0 has no directory of its own and uses `\BaseNamedObjects`: its DACL is printed and left
# as it is.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class ObjectDirectory {
    [StructLayout(LayoutKind.Sequential)]
    struct UnicodeString { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }

    [StructLayout(LayoutKind.Sequential)]
    struct ObjectAttributes {
        public int Length; public IntPtr RootDirectory; public IntPtr ObjectName; public uint Attributes;
        public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService;
    }

    [DllImport("ntdll.dll")]
    static extern int NtOpenDirectoryObject(out IntPtr handle, uint access, ref ObjectAttributes attributes);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool GetKernelObjectSecurity(IntPtr handle, uint information, byte[] descriptor, uint length, out uint needed);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool SetKernelObjectSecurity(IntPtr handle, uint information, byte[] descriptor);

    const uint ReadControl = 0x20000, WriteDac = 0x40000, DaclSecurityInformation = 4;

    static IntPtr Open(string path, uint access) {
        var buffer = Marshal.StringToHGlobalUni(path);
        var name = new UnicodeString { Length = (ushort)(path.Length * 2), MaximumLength = (ushort)(path.Length * 2 + 2), Buffer = buffer };
        var namePointer = Marshal.AllocHGlobal(Marshal.SizeOf(name));
        try {
            Marshal.StructureToPtr(name, namePointer, false);
            var attributes = new ObjectAttributes { Length = Marshal.SizeOf(typeof(ObjectAttributes)), ObjectName = namePointer };
            IntPtr handle;
            int status = NtOpenDirectoryObject(out handle, access, ref attributes);
            if (status != 0) throw new Exception(String.Format("NtOpenDirectoryObject {0}: NTSTATUS 0x{1:x8}", path, status));
            return handle;
        } finally {
            Marshal.FreeHGlobal(namePointer);
            Marshal.FreeHGlobal(buffer);
        }
    }

    public static byte[] GetDacl(string path) {
        var handle = Open(path, ReadControl);
        try {
            uint needed;
            GetKernelObjectSecurity(handle, DaclSecurityInformation, null, 0, out needed);
            var descriptor = new byte[needed];
            if (!GetKernelObjectSecurity(handle, DaclSecurityInformation, descriptor, needed, out needed)) throw new Win32Exception();
            return descriptor;
        } finally {
            CloseHandle(handle);
        }
    }

    public static void SetDacl(string path, byte[] descriptor) {
        var handle = Open(path, WriteDac);
        try {
            if (!SetKernelObjectSecurity(handle, DaclSecurityInformation, descriptor)) throw new Win32Exception();
        } finally {
            CloseHandle(handle);
        }
    }
}
'@

function Get-Dacl([string]$Directory) {
    [Security.AccessControl.RawSecurityDescriptor]::new([ObjectDirectory]::GetDacl($Directory), 0)
}

$session = (Get-Process -Id $PID).SessionId
if ($session -eq 0) {
    Write-Output "session 0 uses \BaseNamedObjects: $((Get-Dacl '\BaseNamedObjects').GetSddlForm('Access'))"
} else {
    $directory = "\Sessions\$session\BaseNamedObjects"
    $descriptor = Get-Dacl $directory
    Write-Output "${directory} before: $($descriptor.GetSddlForm('Access'))"
    $everyone = [Security.Principal.SecurityIdentifier]::new('S-1-1-0')
    # READ_CONTROL 0x20000 and the directory's query 1, traverse 2, create-object 4 and create-subdirectory 8; in
    # SDDL, CCDCLCSWRC.
    $access = 0x2000F
    $ace = [Security.AccessControl.CommonAce]::new('None', 'AccessAllowed', $access, $everyone, $false, $null)
    $descriptor.DiscretionaryAcl.InsertAce($descriptor.DiscretionaryAcl.Count, $ace)
    $bytes = [byte[]]::new($descriptor.BinaryLength)
    $descriptor.GetBinaryForm($bytes, 0)
    [ObjectDirectory]::SetDacl($directory, $bytes)
    Write-Output "${directory} after: $((Get-Dacl $directory).GetSddlForm('Access'))"
}
