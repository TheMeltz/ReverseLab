/*
 * ReverseLab — Shared defensive/triage YARA rules.
 * Mounted read-only inside isolated project runs.
 */

rule Packer_UPX_Signature {
    meta:
        description = "Possible UPX packed binary marker"
        category = "packer"
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx2 = "UPX!" ascii
    condition:
        2 of them
}

rule Android_Dynamic_Code_Loading {
    meta:
        description = "References to Android dynamic class/dex loading APIs"
        category = "android"
    strings:
        $dex1 = "DexClassLoader" ascii
        $dex2 = "PathClassLoader" ascii
        $dex3 = "InMemoryDexClassLoader" ascii
        $dex4 = "BaseDexClassLoader" ascii
        $loadlib = "System.loadLibrary" ascii
        $load = "System.load(" ascii
    condition:
        any of ($dex*) or all of ($load*)
}

rule Android_Reflection_And_Exec {
    meta:
        description = "Java reflection or shell execution markers in Android/Java code"
        category = "android"
    strings:
        $r1 = "Ljava/lang/reflect/Method;" ascii
        $r2 = "Runtime;->exec" ascii
        $r3 = "ProcessBuilder" ascii
        $r4 = "su -c" ascii
    condition:
        2 of them
}

rule Native_Debug_Or_Injection_APIs {
    meta:
        description = "Common anti-debug or dynamic loading native APIs"
        category = "native"
    strings:
        $a1 = "ptrace" ascii
        $a2 = "dlopen" ascii
        $a3 = "dlsym" ascii
        $a4 = "mprotect" ascii
        $a5 = "IsDebuggerPresent" ascii
        $a6 = "VirtualProtect" ascii
    condition:
        2 of them
}

rule Crypto_PEM_Or_Key_Material {
    meta:
        description = "Embedded PEM certificate or private key header"
        category = "crypto"
    strings:
        $p1 = "-----BEGIN PRIVATE KEY-----" ascii
        $p2 = "-----BEGIN RSA PRIVATE KEY-----" ascii
        $p3 = "-----BEGIN CERTIFICATE-----" ascii
        $p4 = "-----BEGIN PUBLIC KEY-----" ascii
    condition:
        any of them
}
