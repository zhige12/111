"""ffmpeg 桥接模块 — 拉取 EasyDarwin 上的 MPEG-TS 流, 转封装 + 重采样后推回.

为什么需要这个模块:
    dexin IP 话筒固件强制输出 MPEG-TS 封装 + 48000 Hz, 而 dexin 收扩机/
    音柱硬件解码器只认裸 MP3 流 + 44100 Hz. 直接让终端拉 EasyDarwin 拉转推
    输出的 /auto{N} 会听到沙沙声.

解决方案:
    EasyDarwin 拉转推到中间路径 /ts_auto{N} (透传, 仍是 MPEG-TS/48k),
    本模块启动 ffmpeg 子进程从 /ts_auto{N} 拉流, 解封装 + 重采样到 44100,
    再推到 /auto{N} (裸 MP3/44.1k). 终端最终拉到的是它能解码的格式.

命令模板:
    ffmpeg -rtsp_transport tcp -i <src> \\
           -vn -ar 44100 -ac 2 -c:a libmp3lame -b:a 128k \\
           -f rtsp <dst>
"""

import asyncio
import logging
from typing import Optional

logger = logging.getLogger(__name__)

# 默认转码参数 (硬编码, 后续验证完毕可提取到 config)
_DEFAULT_SAMPLE_RATE = 44100
_DEFAULT_BITRATE = 128000
_DEFAULT_CHANNELS = 2


async def start_transcode(
    src_url: str,
    dst_url: str,
    *,
    sample_rate: int = _DEFAULT_SAMPLE_RATE,
    bitrate: int = _DEFAULT_BITRATE,
    channels: int = _DEFAULT_CHANNELS,
) -> Optional[asyncio.subprocess.Process]:
    """启动 ffmpeg 转码子进程.

    Args:
        src_url:     源 RTSP 地址 (如 rtsp://host:port/ts_auto121)
        dst_url:     目标 RTSP 地址 (如 rtsp://host:port/auto121)
        sample_rate: 重采样目标采样率 (默认 44100)
        bitrate:     MP3 编码比特率 (默认 128000)
        channels:    声道数 (默认 2 = stereo)

    Returns:
        成功返回 subprocess.Process, 失败返回 None.
    """
    cmd = [
        "ffmpeg",
        "-rtsp_transport", "tcp",
        "-i", src_url,
        "-vn",                           # 忽略视频流
        "-ar", str(sample_rate),         # 重采样
        "-ac", str(channels),            # 声道数
        "-c:a", "libmp3lame",            # MP3 编码器
        "-b:a", str(bitrate),            # 比特率
        "-f", "rtsp",                    # 输出格式
        dst_url,
    ]

    logger.info(f"ffmpeg transcode starting: {' '.join(cmd)}")

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        logger.info(
            f"ffmpeg transcode started (pid={proc.pid}): {src_url} -> {dst_url}"
        )
        return proc
    except FileNotFoundError:
        logger.error(
            "ffmpeg binary not found in PATH — install ffmpeg or check environment"
        )
        return None
    except Exception as exc:
        logger.error(f"ffmpeg transcode failed to start: {exc}")
        return None


async def stop_transcode(proc: Optional[asyncio.subprocess.Process]) -> None:
    """优雅停止 ffmpeg 子进程.

    先 SIGTERM 等待 5 秒, 超时后 SIGKILL 强杀.
    """
    if proc is None:
        return

    if proc.returncode is not None:
        logger.debug(f"ffmpeg already exited (code={proc.returncode})")
        return

    logger.info(f"ffmpeg transcode stopping (pid={proc.pid})")
    try:
        proc.terminate()
        try:
            await asyncio.wait_for(proc.wait(), timeout=5)
        except asyncio.TimeoutError:
            logger.warning(
                f"ffmpeg did not exit after SIGTERM, sending SIGKILL "
                f"(pid={proc.pid})"
            )
            proc.kill()
            await proc.wait()
        logger.info(f"ffmpeg transcode stopped (pid={proc.pid})")
    except Exception as exc:
        logger.error(f"ffmpeg stop error (pid={proc.pid}): {exc}")


async def watch_transcode(
    proc: asyncio.subprocess.Process,
    tag: str = "",
) -> int:
    """等待 ffmpeg 子进程退出, 捕获 stderr 输出并记录日志.

    用于在后台 task 中监控 ffmpeg 生命周期, 异常退出时记录详细日志.

    Args:
        proc: start_transcode 返回的进程
        tag:  日志标识 (通常是连接物理地址)

    Returns:
        进程退出码.
    """
    prefix = f"[{tag}] " if tag else ""

    # 并行读取 stdout/stderr, 但 ffmpeg 主要输出到 stderr
    # 先 await proc.wait() 让进程结束, 再读 stderr
    returncode = await proc.wait()

    stderr_data = b""
    try:
        # 进程结束后 stderr 已 EOF, 可一次性读取
        stderr_data = await asyncio.wait_for(proc.stderr.read(), timeout=2)
    except (asyncio.TimeoutError, Exception):
        pass

    stderr_tail = stderr_data.decode("utf-8", errors="replace")
    # 只保留最后 500 字符 (避免日志爆炸)
    if len(stderr_tail) > 500:
        stderr_tail = "..." + stderr_tail[-500:]

    if returncode == 0:
        logger.info(f"{prefix}ffmpeg transcode exited normally")
    else:
        logger.warning(
            f"{prefix}ffmpeg transcode exited with code {returncode}, "
            f"stderr tail: {stderr_tail}"
        )
    return returncode
