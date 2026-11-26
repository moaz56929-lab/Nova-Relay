"""NTM Mesh modular networking framework (lazy imports keep the mesh engine dependency-light)."""
__version__ = "0.6.0"
__all__ = ["NTM", "Branch", "BranchState", "MeshClient", "NTMResolver", "EnrollmentForm", "add_server",
           "ProtocolEnvelope", "SecureChannel", "TunnelSession", "TransportSelector"]


def __getattr__(name):
    if name in ("NTM", "Branch", "BranchState"):
        from .core import runtime
        return getattr(runtime, name)
    if name in ("ProtocolEnvelope", "SecureChannel", "TunnelSession", "TransportSelector"):
        from . import protocol
        return getattr(protocol, name)
    if name == "MeshClient":
        from .branches.communication.client import MeshClient
        return MeshClient
    if name == "NTMResolver":
        from .branches.communication.naming import NTMResolver
        return NTMResolver
    if name == "EnrollmentForm":
        from .enrollment import EnrollmentForm
        return EnrollmentForm
    if name == "add_server":
        from .cloud import add_server
        return add_server
    raise AttributeError(name)
