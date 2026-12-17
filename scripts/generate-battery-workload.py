"""Generate the seamless moving WT-BATTERY-1.4 workload (requires NumPy and FFmpeg)."""
import subprocess
import sys
import numpy as np

W, H, N = 1920, 1080, 300
x = np.arange(W, dtype=np.float32)[None, :] * (2*np.pi/W)
y = np.arange(H, dtype=np.float32)[:, None] * (2*np.pi/H)
# Every layer travels continuously across both axes. Periodic textures wrap
# seamlessly; no stationary overlays, borders, black areas or white patches.
def texture(k):
    return (28*np.sin(3*x+2*y+k) + 22*np.sin(2*x-3*y+2*k)
            + 13*np.sin(7*x+5*y+k) + 10*np.sin(11*x-8*y+3*k)
            + 7*np.sin(23*x+17*y+2*k) + 4*np.sin(47*x-31*y+k)).astype(np.int16)
a = np.stack([texture(k) for k in (0, 2.094, 4.188)], axis=-1)
b = np.stack([texture(k) for k in (1, 3.094, 5.188)], axis=-1)
cmd = ["ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-f", "rawvideo",
       "-pixel_format", "rgb24", "-video_size", f"{W}x{H}", "-framerate", "30",
       "-i", "-", "-an", "-c:v", "libx264", "-preset", "slow", "-b:v", "800k", "-maxrate", "1000k", "-bufsize", "1600k",
       "-profile:v", "high", "-level:v", "4.0", "-pix_fmt", "yuv420p",
       "-g", "60", "-keyint_min", "60", "-sc_threshold", "0",
       "-color_primaries", "bt709", "-color_trc", "bt709", "-colorspace", "bt709",
       "-movflags", "+faststart", sys.argv[1] if len(sys.argv)>1 else "workload.mp4"]
p = subprocess.Popen(cmd, stdin=subprocess.PIPE)
for i in range(N):
    aa = np.roll(a, (H*i//N, W*i//N), axis=(0, 1))
    bb = np.roll(b, (-H*i//N, 2*W*i//N), axis=(0, 1))
    frame = np.clip(128 + (aa*3 + bb*2)//5, 24, 232).astype(np.uint8)
    p.stdin.write(frame.tobytes())
p.stdin.close()
if p.wait():
    raise SystemExit("FFmpeg failed")
