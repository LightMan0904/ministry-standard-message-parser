__all__ = ["WorkbenchWindow", "create_application", "main"]


def __getattr__(name):
    if name not in __all__:
        raise AttributeError(name)
    import importlib

    mod = importlib.import_module(".app", __name__)
    return getattr(mod, name)
