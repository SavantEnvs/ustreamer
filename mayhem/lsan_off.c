// Leak detection is not a bug class this fleet fuzzes for; ASan and UBSan stay fully on.
int __lsan_is_turned_off(void) { return 1; }
