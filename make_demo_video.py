#!/usr/bin/env python3
"""
Xeltis Play Store Demo Video  —  Cinematic promotional reel
Output: 1920×1080, 30fps, H.264, ~55 seconds
"""

import subprocess, os, tempfile, shutil, sys

BASE  = "/Users/sapiensndatabaye/Projects/WEB/Nova7_Mining"
SS    = f"{BASE}/xeltis-web/tests/e2e/screenshots"
LOGO  = f"{BASE}/xeltis-web/public/xeltis-logo.png"
FONT  = "/System/Library/Fonts/Helvetica.ttc"
FONT_B = "/System/Library/Fonts/Supplemental/Verdana Bold.ttf"
OUT   = f"{BASE}/xeltis_playstore_demo_v2.mp4"
W, H  = 1920, 1080
FPS   = 30
GOLD  = "0xF5C842"
CYAN  = "0x22D3EE"
WHITE = "0xFFFFFF"
DARK  = "0x0A0A0A"
TRANS = 0.9   # xfade transition duration in seconds

SCENES = [
    # (image_file, duration_s, big_title, subtitle)
    ("01-home.png",        5.5, "XELTIS PLATFORM",         "AI-Powered Mineral Intelligence · Available in 180 Countries"),
    ("10-map.png",         6.5, "SmartGrid Satellite Map",  "Scan any coordinate on Earth · Real-time spectral analysis"),
    ("11-dashboard.png",   5.5, "Live Analytics Dashboard", "MCDA confidence · Depth estimates · Economic valuation"),
    ("12-jorc.png",        5.5, "JORC & NI 43-101 Reports", "Bank-grade compliance documents generated in seconds"),
    ("14-twin.png",        5.0, "3D Digital Twin",          "Subsurface geology visualised in real-time 3D"),
    ("13-field.png",       5.0, "Field Intelligence",       "GPS-tagged observations · Offline mode · Mobile-first"),
    ("19-defense.png",     4.5, "Defense & Security",       "C-UAS monitoring · Infrastructure protection · Threat assessment"),
    ("21-agriculture.png", 4.5, "Agriculture Analysis",     "Soil health · Crop suitability · Land productivity"),
    ("22-training.png",    4.5, "Training Academy",         "Expert-led courses · Certifications · 24/7 access"),
    ("05-marketplace.png", 5.5, "Global Marketplace",       "Buy · Sell · Connect  —  mineral assets worldwide"),
]

TMP = tempfile.mkdtemp(prefix="xeltis_vid_")

def esc(s):
    """Escape text for FFmpeg drawtext"""
    return s.replace("'", r"\'").replace(":", r"\:").replace("·", "·")

def build_scene(idx, img_file, dur, title, sub):
    img = f"{SS}/{img_file}"
    out = f"{TMP}/scene_{idx:02d}.mp4"
    frames = int(dur * FPS)
    fade_in  = 0.6
    fade_out = 0.6
    text_in  = 0.7   # when text fades in
    text_out = dur - 0.6

    # Probe image dimensions
    result = subprocess.run(
        ["ffprobe", "-v", "quiet", "-show_entries", "stream=width,height",
         "-of", "csv=p=0", img],
        capture_output=True, text=True
    )
    iw, ih = (int(x) for x in result.stdout.strip().split(","))
    is_portrait = ih > iw

    if is_portrait:
        # Scale to 1920 wide, then pan top→bottom
        scaled_h = int(ih * W / iw)
        pan_distance = max(0, scaled_h - H)
        vf_parts = [
            f"scale={W}:-1",
            # slow vertical pan: top at start, bottom at end
            f"crop={W}:{H}:0:'if(lt(t,0.3),0,if(gt(t,{dur-0.3}),{pan_distance},{pan_distance}*(t-0.3)/({dur-0.6})))'",
        ]
    else:
        # Landscape: scale to fill 1920x1080, slow zoom in from centre
        vf_parts = [
            f"scale=iw*max({W}/iw\\,{H}/ih):ih*max({W}/iw\\,{H}/ih)",
            f"crop={W}:{H}",
            # subtle zoom: 1.0 → 1.07 over the duration
            f"zoompan=z='min(1+0.07*on/{frames},1.07)':x='iw/2-(iw/zoom/2)':y='ih/2-(ih/zoom/2)':d={frames}:fps={FPS}:s={W}x{H}",
        ]

    # Brightness/contrast grade + vignette
    vf_parts += [
        "eq=contrast=1.1:brightness=-0.02:saturation=1.15:gamma=0.97",
        # Darken bottom 35% of frame for text legibility
        f"drawbox=x=0:y={int(H*0.62)}:w={W}:h={int(H*0.38)}:color=black@0.72:t=fill",
        # Gold accent bar
        f"drawbox=x=72:y={int(H*0.62)+18}:w=6:h=100:color={GOLD}:t=fill",
        # Title text
        f"drawtext=fontfile='{FONT_B}'"
        f":text='{esc(title)}'"
        f":fontsize=62:fontcolor={GOLD}"
        f":x=96:y={int(H*0.64)}"
        f":alpha='if(lt(t,{text_in}),(t/{text_in}),if(lt(t,{text_out}),1,({dur}-t)/{fade_out}))'"
        f":shadowcolor=black@0.9:shadowx=2:shadowy=2",
        # Subtitle text
        f"drawtext=fontfile='{FONT}'"
        f":text='{esc(sub)}'"
        f":fontsize=31:fontcolor=white@0.90"
        f":x=96:y={int(H*0.64)+86}"
        f":alpha='if(lt(t,{text_in+0.15}),max(0,(t-0.15)/{text_in}),if(lt(t,{text_out}),1,({dur}-t)/{fade_out}))'"
        f":shadowcolor=black@0.8:shadowx=1:shadowy=1",
    ]

    # Overall fade in/out for the clip
    vf_parts.append(f"fade=t=in:st=0:d={fade_in},fade=t=out:st={dur-fade_out}:d={fade_out}")

    vf = ",".join(vf_parts)

    cmd = [
        "ffmpeg", "-y",
        "-loop", "1", "-t", str(dur), "-i", img,
        "-vf", vf,
        "-c:v", "libx264", "-preset", "fast", "-crf", "18",
        "-r", str(FPS), "-pix_fmt", "yuv420p",
        "-t", str(dur),
        out
    ]
    print(f"  Scene {idx+1}/{len(SCENES)}: {title[:40]}", flush=True)
    result = subprocess.run(cmd, capture_output=True)
    if result.returncode != 0:
        print(f"  ERROR: {result.stderr.decode()[-400:]}")
        sys.exit(1)
    return out


def build_title_card(out_path, dur, lines, fade_out_at):
    """Generic title card on black background using lavfi color source."""
    # Build vf chain — no 'color=' prefix since lavfi input already supplies the frame
    vf_parts = [
        f"drawbox=x=0:y=0:w={W}:h=3:color={CYAN}:t=fill",
        f"drawbox=x=0:y={H-3}:w={W}:h=3:color={GOLD}:t=fill",
    ]
    for i, line in enumerate(lines):
        text, fsize, fcolor, delay = line[:4]
        y_expr = line[4] if len(line) > 4 else f"(h-text_h)/2+{i*80-80}"
        alpha = (f"if(lt(t,{delay+0.6}),max(0,(t-{delay})/0.6),"
                 f"if(lt(t,{fade_out_at}),1,({dur}-t)/0.5))")
        shadow = ":shadowcolor=black@0.9:shadowx=2:shadowy=2" if i == 0 else ":shadowcolor=black@0.7:shadowx=1:shadowy=1"
        font = FONT_B if i == 0 else FONT
        vf_parts.append(
            f"drawtext=fontfile='{font}':text='{esc(text)}'"
            f":fontsize={fsize}:fontcolor={fcolor}"
            f":x=(w-text_w)/2:y={y_expr}"
            f":alpha='{alpha}'{shadow}"
        )
    vf_parts.append(f"fade=t=in:st=0:d=0.5,fade=t=out:st={dur-0.5}:d=0.5")
    vf = ",".join(vf_parts)
    cmd = [
        "ffmpeg", "-y",
        "-f", "lavfi", "-i", f"color=c=0x0A0A0A:s={W}x{H}:r={FPS}",
        "-t", str(dur),
        "-vf", vf,
        "-c:v", "libx264", "-preset", "fast", "-crf", "18",
        "-pix_fmt", "yuv420p",
        out_path
    ]
    r = subprocess.run(cmd, capture_output=True)
    if r.returncode != 0:
        print(f"  ERROR title card: {r.stderr.decode()[-400:]}")
        sys.exit(1)
    return out_path


def build_intro():
    out = f"{TMP}/scene_intro.mp4"
    dur = 4.5
    lines = [
        ("XELTIS", 110, GOLD,  0.0, "(h-text_h)/2-70"),
        ("Mineral Intelligence Platform",         36, "0xFFFFFF", 0.4, "(h)/2+22"),
        ("AI · Satellite · Earth Observation · 180 Countries", 23, CYAN, 0.8, "(h)/2+78"),
    ]
    print("  Intro card...", flush=True)
    return build_title_card(out, dur, lines, fade_out_at=4.0)
    return out


def build_outro():
    out = f"{TMP}/scene_outro.mp4"
    dur = 5.0
    lines = [
        ("Download Now",                              90, GOLD,  0.0, "(h-text_h)/2-60"),
        ("app.xeltis.org",                            40, "0xFFFFFF", 0.4, "(h)/2+22"),
        ("Google Play  ·  Android  ·  Xeltis Platform", 24, CYAN, 0.8, "(h)/2+82"),
    ]
    print("  Outro card...", flush=True)
    return build_title_card(out, dur, lines, fade_out_at=4.5)


def xfade_concat(clips):
    """Chain clips together with xfade transitions"""
    if len(clips) == 1:
        return clips[0]

    current = clips[0]
    for i, next_clip in enumerate(clips[1:], 1):
        merged = f"{TMP}/merged_{i:02d}.mp4"
        # Get duration of current clip
        dur_res = subprocess.run(
            ["ffprobe", "-v", "quiet", "-show_entries", "format=duration",
             "-of", "csv=p=0", current],
            capture_output=True, text=True
        )
        cur_dur = float(dur_res.stdout.strip())
        offset = round(cur_dur - TRANS, 4)

        transitions = ["fade", "smoothleft", "slideleft", "fadeblack", "wipeleft", "circlecrop"]
        effect = transitions[i % len(transitions)]

        cmd = [
            "ffmpeg", "-y",
            "-i", current, "-i", next_clip,
            "-filter_complex",
            f"[0:v][1:v]xfade=transition={effect}:duration={TRANS}:offset={offset}[v]",
            "-map", "[v]",
            "-c:v", "libx264", "-preset", "fast", "-crf", "18",
            "-pix_fmt", "yuv420p",
            merged
        ]
        print(f"  Merging clip {i}/{len(clips)-1} with '{effect}' transition...", flush=True)
        r = subprocess.run(cmd, capture_output=True)
        if r.returncode != 0:
            print(f"  xfade error: {r.stderr.decode()[-300:]}")
            sys.exit(1)
        current = merged

    return current


def main():
    print(f"\n🎬 Xeltis Demo Video Generator")
    print(f"   Output: {OUT}")
    print(f"   Scenes: {len(SCENES) + 2} (intro + {len(SCENES)} features + outro)\n")

    clips = []

    print("Building intro card...")
    clips.append(build_intro())

    print(f"\nBuilding {len(SCENES)} feature scenes...")
    for i, (img, dur, title, sub) in enumerate(SCENES):
        clips.append(build_scene(i, img, dur, title, sub))

    print("\nBuilding outro card...")
    clips.append(build_outro())

    print(f"\nConcatenating {len(clips)} clips with xfade transitions...")
    final = xfade_concat(clips)

    print(f"\nFinalizing output: {OUT}")
    # Final encode with good quality settings
    cmd = [
        "ffmpeg", "-y", "-i", final,
        "-c:v", "libx264", "-preset", "medium", "-crf", "17",
        "-profile:v", "high", "-level", "4.0",
        "-pix_fmt", "yuv420p",
        "-movflags", "+faststart",
        OUT
    ]
    r = subprocess.run(cmd, capture_output=True)
    if r.returncode != 0:
        print(f"Final encode error: {r.stderr.decode()[-400:]}")
        sys.exit(1)

    # Get file size and duration
    size_mb = os.path.getsize(OUT) / 1e6
    dur_res = subprocess.run(
        ["ffprobe", "-v", "quiet", "-show_entries", "format=duration", "-of", "csv=p=0", OUT],
        capture_output=True, text=True
    )
    total_dur = float(dur_res.stdout.strip())

    print(f"\n✅ Done!")
    print(f"   File:     {OUT}")
    print(f"   Duration: {total_dur:.1f}s")
    print(f"   Size:     {size_mb:.1f} MB")
    print(f"   Ready for Google Play Store upload\n")

    shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    main()
