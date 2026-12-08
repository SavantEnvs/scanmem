/* Disable LeakSanitizer for every fuzz/standalone binary (leaks are not the bug class we fuzz for). */
int __lsan_is_turned_off(void) { return 1; }
