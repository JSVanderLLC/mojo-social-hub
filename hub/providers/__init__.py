"""The networks the hub can talk to.

SIGN_INS are the places a person signs in. NETWORKS are the places a post can
go. They differ because one Meta sign-in yields both Facebook and Instagram.
"""
from . import linkedin, meta, threads, tiktok, x
from .base import ProviderError

SIGN_INS = {x.NAME: x, threads.NAME: threads, meta.NAME: meta, linkedin.NAME: linkedin,
            tiktok.NAME: tiktok}
NETWORKS = {
    x.NAME: x,
    threads.NAME: threads,
    meta.Facebook.NAME: meta.Facebook,
    meta.Instagram.NAME: meta.Instagram,
    linkedin.NAME: linkedin,
    tiktok.NAME: tiktok,
}

__all__ = ["SIGN_INS", "NETWORKS", "ProviderError"]
