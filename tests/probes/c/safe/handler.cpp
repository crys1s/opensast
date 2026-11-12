#include <cstdlib>
#include <string>
#include <unistd.h>

namespace app {

class Sink {
public:
    virtual void handle(const char *data) = 0;
};

class Shell : public Sink {
public:
    void handle(const char *data) {
        std::string cmd = std::string("echo ") + data;
        system(cmd.c_str());
    }
};

class Logger : public Sink {
public:
    void handle(const char *data) { (void)data; }
};

void serve(int fd)
{
    char buf[128] = {0};
    read(fd, buf, sizeof(buf) - 1);
    const Sink &s = Logger();       // the object is a Logger: Shell::handle never sees buf
    s.handle(buf);
}

}  // namespace app
