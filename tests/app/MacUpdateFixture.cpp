#include <cstring>

// The updater probes the staged app and relaunches it after swap or rollback.
// Keep this binary independent of Qt and of any system executable's signature.
int main(int argc, char** argv) {
  if (argc == 2 && std::strcmp(argv[1], "--version") == 0)
    return 0;
  if (argc == 3 && std::strcmp(argv[1], "--update-result") == 0 &&
      (std::strcmp(argv[2], "0") == 0 || std::strcmp(argv[2], "1") == 0))
    return 0;
  return 1;
}
