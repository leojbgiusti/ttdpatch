
inline void free(void *ptr) {
  asm volatile ("call dfree" : "+D" (ptr) : : "eax", "ebx", "esi", "memory", "cc");
}

inline void *malloc(size_t size) {
  void *ptr;
  asm volatile("call dmalloc" : "=D" (ptr), "+c" (size) : : "memory", "cc");
  return ptr;
}

// defragment dynamic memory
void memcompact() asm("dmemcompact");

