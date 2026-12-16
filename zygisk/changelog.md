Hotfix release for **ReVector v1.0.1**.

### 🩹 Fixes
*   **Fixed companion SIGSEGV on thread exit:** Kept `libsqlite` loaded in the Zygisk companion instead of calling `dlclose()` per request, preventing `pthread_key_clean_all` crashes.
