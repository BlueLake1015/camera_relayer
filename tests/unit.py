"""Makes test clips with the bundled FFmpeg and runs the unit tests: unit.py <relay_unit> <sdk>"""
import os, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

program, sdk = sys.argv[1], Path(sys.argv[2])
exe = ".exe" if os.name == "nt" else ""
env = dict(os.environ, LD_LIBRARY_PATH=str(sdk / "lib"))
CLIPS = {
    "h264.h264": ["-c:v", "libx264", "-preset", "veryfast", "-g", "50", "-bf", "2"],
    "h264-slices.mp4": ["-c:v", "libx264", "-preset", "veryfast", "-g", "25", "-x264-params", "slices=4"],
    "h265.mp4": ["-c:v", "libx265", "-preset", "ultrafast", "-x265-params", "log-level=error:keyint=50:min-keyint=50"],
}
with tempfile.TemporaryDirectory() as tmp:
    def make(item):
        name, options = item
        out = str(Path(tmp) / name)
        subprocess.run([str(sdk / "bin" / f"ffmpeg{exe}"), "-v", "error", "-f", "lavfi", "-i", "testsrc2=s=320x240:r=25:d=10",
                        "-pix_fmt", "yuv420p", *options, out], check=True, env=env)
        return out
    with ThreadPoolExecutor() as pool:
        clips = list(pool.map(make, CLIPS.items()))
    sys.exit(subprocess.run([program, tmp, *clips]).returncode)
