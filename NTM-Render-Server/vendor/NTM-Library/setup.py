from setuptools import setup, Extension
try:
    import pybind11
    ext_modules=[Extension("ntm_mesh._fastops", ["src/ntm_mesh/native/fastops.cpp"], include_dirs=[pybind11.get_include()], language="c++", extra_compile_args=["-std=c++17"], optional=True)]
except ImportError:
    ext_modules=[]
setup(ext_modules=ext_modules)
