#!/usr/bin/env python3
"""LocalDPI 应用图标生成器（自制原创图形，无第三方素材）。

设计：深蓝渐变圆角方底 + 白色盾牌 + 盾内闪电镂空（象征本地网络防护/加速）。
4 倍超采样抗锯齿，输出多尺寸 .ico（16/32/48/256）。
"""
import struct
from PIL import Image, ImageDraw, ImageFilter

SS = 4                      # 超采样倍数
BASE = 256 * SS             # 画布 1024
ICO_SIZES = [16, 32, 48, 256]


def lerp(a, b, t):
    return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))


def make_background(size):
    """垂直渐变圆角矩形背景。"""
    top = (46, 106, 226)      # #2E6AE2
    bottom = (18, 42, 106)    # #122A6A
    bg = Image.new("RGB", (size, size), bottom)
    px = bg.load()
    for y in range(size):
        c = lerp(top, bottom, y / (size - 1))
        for x in range(size):
            px[x, y] = c
    mask = Image.new("L", (size, size), 0)
    d = ImageDraw.Draw(mask)
    radius = int(size * 0.215)
    d.rounded_rectangle([0, 0, size - 1, size - 1], radius=radius, fill=255)
    out = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    out.paste(bg, (0, 0), mask)
    return out


def shield_polygon(size):
    """盾牌轮廓（归一化坐标 → 画布）。"""
    pts = [
        (0.290, 0.238), (0.500, 0.208), (0.710, 0.238),
        (0.710, 0.470), (0.680, 0.585), (0.500, 0.790),
        (0.320, 0.585), (0.290, 0.470),
    ]
    return [(x * size, y * size) for x, y in pts]


def bolt_polygon(size):
    """闪电轮廓（归一化坐标 → 画布），位于盾牌内部。"""
    pts = [
        (0.560, 0.300), (0.415, 0.505), (0.497, 0.505),
        (0.440, 0.678), (0.596, 0.462), (0.512, 0.462),
        (0.578, 0.300),
    ]
    return [(x * size, y * size) for x, y in pts]


def render_master():
    size = BASE
    bg = make_background(size)

    # 盾牌 mask（含闪电镂空）
    shield = Image.new("L", (size, size), 0)
    ImageDraw.Draw(shield).polygon(shield_polygon(size), fill=255)
    bolt = Image.new("L", (size, size), 0)
    ImageDraw.Draw(bolt).polygon(bolt_polygon(size), fill=255)
    shield_mask = Image.composite(
        Image.new("L", (size, size), 0), shield, bolt)

    # 阴影：盾牌 mask 偏移 + 模糊
    shadow_src = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    shadow_src.paste((0, 0, 0, 110), (0, 0), shield_mask)
    shadow = shadow_src.filter(ImageFilter.GaussianBlur(size * 0.016))
    shifted = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    shifted.paste(shadow, (int(size * 0.012), int(size * 0.02)))

    # 合成：背景 → 阴影 → 白盾
    canvas = Image.alpha_composite(bg, shifted)
    shield_layer = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    shield_layer.paste((248, 250, 252, 255), (0, 0), shield_mask)
    # 白盾上沿加一点点冷色渐变，增加质感
    grad = Image.new("L", (size, size), 0)
    gp = grad.load()
    for y in range(size):
        v = int(30 * (y / size))
        for x in range(size):
            gp[x, y] = v
    tint = Image.new("RGBA", (size, size), (15, 34, 78, 255))
    tint.putalpha(Image.composite(grad, Image.new("L", (size, size), 0), shield_mask))
    shield_layer = Image.alpha_composite(shield_layer, tint)

    canvas = Image.alpha_composite(canvas, shield_layer)

    # 背景内侧高光：顶部柔和渐隐（无硬边）
    highlight = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    hp = highlight.load()
    fade_end = size * 0.52
    for y in range(int(fade_end)):
        a = int(34 * (1 - y / fade_end))
        for x in range(size):
            hp[x, y] = (255, 255, 255, a)
    hmask = Image.new("L", (size, size), 0)
    ImageDraw.Draw(hmask).rounded_rectangle(
        [0, 0, size - 1, size - 1], radius=int(size * 0.215), fill=255)
    highlight.putalpha(Image.composite(
        highlight.getchannel("A"), Image.new("L", (size, size), 0), hmask))
    canvas = Image.alpha_composite(canvas, highlight)

    return canvas


def downscale(img, size):
    return img.resize((size, size), Image.Resampling.LANCZOS)


def write_ico(frames, path):
    """手写标准 ICO 容器（32bpp BGRA + AND mask）。"""
    entries = []
    blobs = []
    offset = 6 + 16 * len(frames)
    for size, im in frames:
        rgba = im.convert("RGBA")
        w = h = size
        # BITMAPINFOHEADER：高度含 XOR+AND 两倍
        header = struct.pack(
            "<IiiHHIIiiII",
            40, w, h * 2, 1, 32, 0, w * h * 4, 0, 0, 0, 0)
        # 像素：BGRA，自下而上
        pixels = bytearray()
        data = rgba.load()
        for y in range(h - 1, -1, -1):
            for x in range(w):
                r, g, b, a = data[x, y]
                pixels += bytes((b, g, r, a))
        # AND mask：全 0（透明由 alpha 通道决定），每行按 32 位对齐
        row_bytes = ((w + 31) // 32) * 4
        and_mask = bytes(row_bytes * h)
        blob = header + bytes(pixels) + and_mask
        entries.append((size, offset, len(blob)))
        blobs.append(blob)
        offset += len(blob)

    out = bytearray()
    out += struct.pack("<HHH", 0, 1, len(frames))  # ICONDIR
    for size, off, ln in entries:
        b = 0 if size >= 256 else size
        out += struct.pack(
            "<BBBBHHII", b, b, 0, 0, 1, 32, ln, off)
    for blob in blobs:
        out += blob
    with open(path, "wb") as f:
        f.write(bytes(out))
    print(f"wrote {path}: {len(out)} bytes, sizes={ICO_SIZES}")


def main():
    master = render_master()
    master.save("/tmp/icon_preview_256.png")
    downscale(master, 256).save("/tmp/icon_256.png")
    downscale(master, 48).resize((192, 192), Image.Resampling.NEAREST).save(
        "/tmp/icon_48_zoom.png")
    downscale(master, 16).resize((128, 128), Image.Resampling.NEAREST).save(
        "/tmp/icon_16_zoom.png")

    frames = [(s, downscale(master, s)) for s in ICO_SIZES]
    write_ico(frames, "src/LocalDPI.App/Assets/appicon.ico")


if __name__ == "__main__":
    main()
