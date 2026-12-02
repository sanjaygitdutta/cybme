# Keep Kotlinx Serialization models & generated serializers
-keepattributes *Annotation*, InnerClasses, Signature
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.cybme.app.domain.model.**$$serializer { *; }
-keep class com.cybme.app.domain.model.VerifiedHelpline { *; }
-keepclassmembers class com.cybme.app.domain.model.** {
    *** Companion;
}
-keepclasseswithmembers class com.cybme.app.domain.model.** {
    kotlinx.serialization.KSerializer serializer(...);
}

# Keep WorkManager CoroutineWorker instantiated via reflection
-keep class com.cybme.app.data.worker.ThreatFeedSyncWorker { *; }

# Keep CallScreeningService & Application entry points
-keep class com.cybme.app.CybmeApplication { *; }
-keep class com.cybme.app.service.CybmeCallScreeningService { *; }

# Suppress benign warnings from optional transitive annotations
-dontwarn org.codehaus.mojo.animal_sniffer.IgnoreJRERequirement
-dontwarn javax.annotation.**
