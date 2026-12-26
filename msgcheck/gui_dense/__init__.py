__all__ = ["WorkbenchWindow", "create_application", "main"]

def __getattr__(name):
    from . import app
    return getattr(app, name)
