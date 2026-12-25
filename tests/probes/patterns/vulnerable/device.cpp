struct Module { int address; };

extern "C" int module_close(Module* m) {
    delete m;
    int last = m->address; // expect: SAST-MEM-009
    return last;
}
