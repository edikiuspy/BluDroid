plugins {
    id("com.android.application")
}

android {
    namespace = "com.edikiuspy.ps5blu"
    compileSdk {
        version = release(36)
    }

    defaultConfig {
        applicationId = "com.edikiuspy.ps5blu"
        minSdk = 26
        targetSdk = 36
        versionCode = 1
        versionName = "0.1.0"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    androidResources {
        noCompress += listOf("bin")
    }
}
