struct Module { int address; };

extern "C" void module_free(Module* m) { delete m; }

// another entry point: m is a different object here
extern "C" int module_address(Module* m) {
    return m->address;
}
