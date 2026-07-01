"""EasyDarwin 流媒体服务器 API 客户端.

封装三个核心接口:
  - stream_start:  拉转推 — 让 EasyDarwin 从源路径拉流, 以 customPath 对外提供
  - stream_stop:   停止拉转推 (通过拉流 ID)
  - check_pusher:  查询推流列表, 确认某路推流是否已建立

参考原 C# 版 ComponentFactory.PullAndPush (拉转推)
和 GxDevice.IPMicoCmdPKT 中的推流就绪探测逻辑.
"""

import asyncio
import json
import logging
from typing import Optional
from urllib.parse import quote

import aiohttp

logger = logging.getLogger(__name__)

_UA = "YJGB client Runtime/+https://www.96335.com/"


async def stream_start(
    api_url: str,
    src_rtsp_url: str,
    custom_path: str,
    *,
    max_retries: int = 3,
    interval: float = 0.5,
) -> Optional[str]:
    """调用 /api/v1/stream/start 建立拉转推.

    Args:
        api_url:      EasyDarwin 管理 API 地址, 如 "http://172.16.3.77:10008"
        src_rtsp_url: 源 RTSP 地址, 如 "rtsp://172.16.3.77:55082/designated_auto121"
        custom_path:  目标路径, 如 "auto121"
        max_retries:  最大重试次数
        interval:     重试间隔秒数

    Returns:
        成功返回拉流 ID 字符串 (如 "abc123"), 失败返回 None.
    """
    url = (
        f"{api_url.rstrip('/')}/api/v1/stream/start"
        f"?url={quote(src_rtsp_url, safe='')}"
        f"&transType=tcp"
        f"&customPath={quote(custom_path, safe='')}"
    )

    timeout = aiohttp.ClientTimeout(total=10)
    already_exists = False
    async with aiohttp.ClientSession(timeout=timeout) as session:
        for i in range(1, max_retries + 1):
            try:
                async with session.get(url, headers={"User-Agent": _UA}) as resp:
                    body = await resp.text()
                    # 路径已存在: EasyDarwin 返回 "Path xxx already exists"
                    # 说明上一轮已成功创建, 不应重试, 直接返回 None 让上层不保存 ID
                    if "already exists" in body:
                        logger.info(
                            "EasyDarwin stream_start: path %s already exists "
                            "(attempt %d) — previous session reused, no new id",
                            custom_path, i,
                        )
                        already_exists = True
                        break
                    if resp.status != 200:
                        logger.debug(
                            "EasyDarwin stream_start retry %d/%d (HTTP %d): %s",
                            i, max_retries, resp.status, custom_path,
                        )
                        await asyncio.sleep(interval)
                        continue
                    # 解析响应提取拉流 ID (支持 JSON / 纯字符串两种格式)
                    stream_id = _extract_stream_id(body)
                    if stream_id:
                        logger.info(
                            "EasyDarwin stream_start OK: %s -> %s "
                            "(id=%s, attempt %d)",
                            src_rtsp_url, custom_path, stream_id, i,
                        )
                        return stream_id
                    # HTTP 200 但无法识别 ID — 记录后继续重试
                    logger.warning(
                        "EasyDarwin stream_start: no ID in response "
                        "(attempt %d): %s",
                        i, body[:200],
                    )
            except Exception as exc:
                logger.warning(
                    "EasyDarwin stream_start error %d/%d: %s",
                    i, max_retries, exc,
                )
                await asyncio.sleep(interval)

    if already_exists:
        # 路径已存在说明 EasyDarwin 上已有同名拉转推 session (上次启动残留),
        # 上层应跳过保存 ID 并继续后续流程, 而非当作失败处理.
        logger.info(
            "EasyDarwin stream_start: %s already exists, treat as no-op "
            "(caller should skip stream_stop)",
            custom_path,
        )
        return ""

    logger.warning(
        "EasyDarwin stream_start FAILED after %d retries: %s -> %s",
        max_retries, src_rtsp_url, custom_path,
    )
    return None


async def stream_stop(api_url: str, stream_id: str) -> bool:
    """调用 /api/v1/stream/stop 停止拉转推.

    Args:
        api_url:    EasyDarwin 管理 API 地址
        stream_id:  拉流 ID (stream_start 返回值)

    Returns:
        True 表示成功 (或已不存在), False 表示失败.
    """
    if not stream_id:
        logger.warning("EasyDarwin stream_stop: empty stream_id, skipping")
        return False

    url = (
        f"{api_url.rstrip('/')}/api/v1/stream/stop"
        f"?id={quote(stream_id, safe='')}"
    )

    timeout = aiohttp.ClientTimeout(total=10)
    try:
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(url, headers={"User-Agent": _UA}) as resp:
                body = await resp.text()
                logger.info(
                    "EasyDarwin stream_stop: id=%s (status=%d)",
                    stream_id, resp.status,
                )
                return resp.status == 200
    except Exception as exc:
        logger.warning("EasyDarwin stream_stop error: %s", exc)
        return False


async def check_pusher(
    api_url: str,
    path_keyword: str,
    *,
    max_retries: int = 300,
    interval: float = 2.0,
) -> bool:
    """查询 /api/v1/pushers 确认推流是否已建立.

    在推流列表 JSON 里搜索 path 字段是否包含关键词.
    EasyDarwin /api/v1/pushers 返回格式:
        {"total": 1, "rows": [{"id": "...", "path": "designated_auto121", ...}]}

    Args:
        api_url:      EasyDarwin 管理 API 地址
        path_keyword: 推流路径关键词, 如 "designated_auto121"
        max_retries:  最大重试次数 (默认 300, 合计约 10 分钟)
        interval:     重试间隔秒数

    Returns:
        True 表示推流已建立, False 表示未找到.
    """
    url = f"{api_url.rstrip('/')}/api/v1/pushers"

    timeout = aiohttp.ClientTimeout(total=10)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        for i in range(1, max_retries + 1):
            try:
                async with session.get(url, headers={"User-Agent": _UA}) as resp:
                    body = await resp.text()
                    # 直接在响应体里搜索路径关键词
                    # path 字段值就是推流路径, 如 "designated_auto121"
                    if path_keyword in body:
                        logger.info(
                            "EasyDarwin pusher found: %s (attempt %d)",
                            path_keyword, i,
                        )
                        return True
                    if i <= 3 or i % 30 == 0:
                        logger.debug(
                            "EasyDarwin pusher not found retry %d/%d: %s "
                            "(body preview: %s)",
                            i, max_retries, path_keyword, body[:200],
                        )
            except Exception as exc:
                logger.warning(
                    "EasyDarwin check_pusher error %d/%d: %s",
                    i, max_retries, exc,
                )
            await asyncio.sleep(interval)

    logger.warning(
        "EasyDarwin pusher NOT found after %d retries: %s",
        max_retries, path_keyword,
    )
    return False


def _extract_stream_id(body: str) -> Optional[str]:
    """从 stream_start 响应中提取拉流 ID.

    EasyDarwin 实际返回有三种格式:
      1. JSON object: {"ID": "xxx"} 或 {"id": "xxx"}
      2. JSON string: "m2gng2fDR" (带引号的 JSON-encoded string)
      3. 纯字符串: m2gng2fDR (不带引号)

    排除错误响应 (如 "Path xxx already exists" / "404 page not found").
    """
    if not body:
        return None
    body = body.strip()

    # 已知错误/非 ID 响应直接跳过
    lower = body.lower()
    if "already exists" in lower or "not found" in lower or "<html" in lower:
        return None

    # 尝试 JSON 解析
    try:
        data = json.loads(body)
        if isinstance(data, dict):
            stream_id = data.get("ID") or data.get("id")
            if stream_id:
                return str(stream_id)
        elif isinstance(data, str):
            # JSON-encoded string: "m2gng2fDR" (json.loads 已剥离引号)
            if data and 4 <= len(data) <= 64:
                return data
        return None
    except (json.JSONDecodeError, ValueError):
        pass

    # 非 JSON: 判定为纯字符串 ID, 仅当是合理长度的可见 ASCII 标识符
    # EasyDarwin ID 通常 6~32 字符, 字母数字组合 (如 "RkSk7cBvRz")
    if 4 <= len(body) <= 64 and body.isprintable() and not body.startswith("{"):
        # 排除包含换行/空格明显的多段文本
        if "\n" not in body and " " not in body:
            return body
    return None
