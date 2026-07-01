"""ffmpeg 桥接模块 — 拉取 EasyDarwin 上的 MPEG-TS 流, 剥离封装后推回.

为什么需要这个模块:
    dexin IP 话筒固件强制输出 MPEG-TS 封装 (含 PAT/PMT 等_TS 包头),
    而 dexin 收扩机/音柱硬件解码器只认裸 MP3 ES 流. 直接让终端拉
    EasyDarwin 拉转推输出的 /auto{N} 会听到沙沙声.

解决方案 (只转封装, 不转码):
    EasyDarwin 拉转推到中间路径 /ts_auto{N} (透传, 仍是 MPEG-TS),
    本模块启动 ffmpeg 子进程从 /ts_auto{N} 拉流, 剥离 MPEG-TS 封装,
    直接复制音频包 (-c:a copy) 到 /auto{N} (裸 MP3 ES 流).

    编码参数完全保留 (Layer 3 + 48kHz + 128kbps), 与 dexin 原厂平台
    输出格式完全一致. CPU 占用极低 (<1%), 无音质损失.

命令模板:
    ffmpeg -rtsp_transport tcp -i <src> \\
           -vn -c:a copy \\
           -f rtsp <dst>

为什么不重采样到 44100:
    早期方案曾重采样 48k → 44.1k + 重编码 (libmp3lame), 但实测发现
    dexin 原厂平台直接用 48kHz 裸流就能让终端正常播响, 说明根因不在
    采样率, 而在 MPEG-TS 封装本身. 重采样是多余的副作用, 已移除.
"""

import asyncio
import logging
from typing import Optional

logger = logging.getLogger(__name__)


async def start_transcode(
    src_url: str,
    dst_url: str,
) -> Optional[asyncio.subprocess.Process]:
    """启动 ffmpeg 转封装子进程 (不转码).

    用 -c:a copy 直接复制音频包字节, 仅剥离 MPEG-TS 封装.
    编码参数 (Layer 3 / 48kHz / 128kbps) 完全保留.

    Args:
        src_url:  源 RTSP 地址 (如 rtsp://host:port/ts_auto121, MPEG-TS 封装)
        dst_url:  目标 RTSP 地址 (如 rtsp://host:port/auto121, 裸 MP3 ES 流)

    Returns:
        成功返回 subprocess.Process, 失败返回 None.
    """
    cmd = [
        "ffmpeg",
        "-rtsp_transport", "tcp",
        "-i", src_url,
        "-vn",                           # 忽略视频流
        "-c:a", "copy",                  # 直接复制音频包, 不重新编码
        "-f", "rtsp",                    # 输出格式 (RTSP 推流)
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
