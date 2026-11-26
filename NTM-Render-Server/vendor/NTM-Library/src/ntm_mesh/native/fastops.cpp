// Optional C++17 acceleration. FNV-1a is a non-cryptographic diagnostic checksum only.
#include <cstdint>
#include <cstddef>
#include <pybind11/pybind11.h>
#include <pybind11/buffer_info.h>
namespace py = pybind11;
static std::uint64_t fnv1a(py::buffer b) {
    py::buffer_info i=b.request(); auto *p=static_cast<const unsigned char*>(i.ptr);
    std::uint64_t h=14695981039346656037ULL;
    for (py::ssize_t n=0;n<i.size*i.itemsize;++n) { h^=p[n]; h*=1099511628211ULL; }
    return h;
}
PYBIND11_MODULE(_fastops,m) { m.doc()="Optional non-cryptographic NTM native helpers"; m.def("fnv1a",&fnv1a); }
