# Release shrinking (R8). The UniFFI bindings call into libpvault_ffi.so through JNA, which looks
# up classes, fields and methods reflectively: keep JNA and the generated package whole.
-keep class com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.** { public *; }
-keep class org.example.pvault.ffi.** { *; }
-dontwarn java.awt.**
-dontwarn com.sun.jna.**
# Log calls are not used for values anywhere; strip any verbose/debug logging that slips in.
-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
}
