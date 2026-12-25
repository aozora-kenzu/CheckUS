<#
.SYNOPSIS
    Generates custom CheckUS application icons (appicon.png and multi-size icon.ico)
    in GitHub Dark visual style without external image assets.
#>
param(
    [string]$OutputDir = (Join-Path $PSScriptRoot '..\src\CheckUS.App\Assets')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.Drawing

function New-RoundedRectPath {
    param(
        [float]$X,
        [float]$Y,
        [float]$Width,
        [float]$Height,
        [float]$Radius
    )
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = [float]($Radius * 2.0)
    $path.AddArc($X, $Y, $d, $d, 180, 90)
    $path.AddArc([float]($X + $Width - $d), $Y, $d, $d, 270, 90)
    $path.AddArc([float]($X + $Width - $d), [float]($Y + $Height - $d), $d, $d, 0, 90)
    $path.AddArc($X, [float]($Y + $Height - $d), $d, $d, 90, 90)
    $path.CloseFigure()
    return $path
}

function New-CheckUsBitmap {
    param([int]$Size)

    $bmp = New-Object System.Drawing.Bitmap($Size, $Size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)

    $s = [float]$Size
    $pad = [float]([Math]::Max(1.0, $s * 0.045))
    $rectSize = [float]($s - ($pad * 2.0))
    $radius = [float]($s * 0.22)

    $pt1 = New-Object System.Drawing.PointF($pad, $pad)
    $pt2 = New-Object System.Drawing.PointF([float]($pad + $rectSize), [float]($pad + $rectSize))
    # GitHub Dark panel (#161b22) to base (#0d1117)
    $cTop = [System.Drawing.Color]::FromArgb(255, 22, 27, 34)
    $cBot = [System.Drawing.Color]::FromArgb(255, 13, 17, 23)

    $bgPath = New-RoundedRectPath -X $pad -Y $pad -Width $rectSize -Height $rectSize -Radius $radius
    $bgBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush($pt1, $pt2, $cTop, $cBot)
    $g.FillPath($bgBrush, $bgPath)

    # Subtle ambient radial glow top-left (GitHub Dark Blue #58a6ff)
    $glowPath = New-Object System.Drawing.Drawing2D.GraphicsPath
    $glowPath.AddEllipse($pad, $pad, [float]($rectSize * 0.90), [float]($rectSize * 0.90))
    $glowBrush = New-Object System.Drawing.Drawing2D.PathGradientBrush($glowPath)
    $glowBrush.CenterColor = [System.Drawing.Color]::FromArgb(52, 88, 166, 255)
    $glowBrush.SurroundColors = @([System.Drawing.Color]::FromArgb(0, 88, 166, 255))
    $g.SetClip($bgPath)
    $g.FillPath($glowBrush, $glowPath)
    $g.ResetClip()

    # Outer border (#30363d)
    $borderWidth = [float]([Math]::Max(1.0, $s * 0.032))
    $borderPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 48, 54, 61), $borderWidth)
    $g.DrawPath($borderPen, $bgPath)

    # Envelope body (GitHub Dark Blue #58a6ff)
    $stroke = [float]([Math]::Max(1.4, $s * 0.064))
    $bluePen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 88, 166, 255), $stroke)
    $bluePen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $bluePen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    $bluePen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round

    $envX = [float]($s * 0.19)
    $envY = [float]($s * 0.25)
    $envW = [float]($s * 0.56)
    $envH = [float]($s * 0.42)
    $envR = [float]([Math]::Max(1.5, $s * 0.065))

    $envPath = New-RoundedRectPath -X $envX -Y $envY -Width $envW -Height $envH -Radius $envR
    $envFill = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(24, 88, 166, 255))
    $g.FillPath($envFill, $envPath)
    $g.DrawPath($bluePen, $envPath)

    # Envelope flap V line
    $flapLeft = New-Object System.Drawing.PointF([float]($envX + ($envW * 0.07)), [float]($envY + ($envH * 0.14)))
    $flapMid = New-Object System.Drawing.PointF([float]($envX + ($envW * 0.50)), [float]($envY + ($envH * 0.56)))
    $flapRight = New-Object System.Drawing.PointF([float]($envX + ($envW * 0.93)), [float]($envY + ($envH * 0.14)))
    $g.DrawLines($bluePen, [System.Drawing.PointF[]]@($flapLeft, $flapMid, $flapRight))

    # Verified green badge circle bottom-right (#3fb950)
    $badgeR = [float]([Math]::Max(3.2, $s * 0.175))
    $badgeCx = [float]($s * 0.71)
    $badgeCy = [float]($s * 0.67)
    $cutBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 13, 17, 23))
    $greenBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 63, 185, 80))

    $outerR = [float]($badgeR * 1.24)
    $g.FillEllipse($cutBrush, [float]($badgeCx - $outerR), [float]($badgeCy - $outerR), [float]($outerR * 2.0), [float]($outerR * 2.0))
    $g.FillEllipse($greenBrush, [float]($badgeCx - $badgeR), [float]($badgeCy - $badgeR), [float]($badgeR * 2.0), [float]($badgeR * 2.0))

    # Crisp dark checkmark inside green badge
    $checkStroke = [float]([Math]::Max(1.2, $s * 0.052))
    $checkPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 13, 17, 23), $checkStroke)
    $checkPen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $checkPen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    $checkPen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round

    $ck1 = New-Object System.Drawing.PointF([float]($badgeCx - ($badgeR * 0.44)), [float]($badgeCy + ($badgeR * 0.02)))
    $ck2 = New-Object System.Drawing.PointF([float]($badgeCx - ($badgeR * 0.10)), [float]($badgeCy + ($badgeR * 0.36)))
    $ck3 = New-Object System.Drawing.PointF([float]($badgeCx + ($badgeR * 0.48)), [float]($badgeCy - ($badgeR * 0.32)))
    $g.DrawLines($checkPen, [System.Drawing.PointF[]]@($ck1, $ck2, $ck3))

    $checkPen.Dispose()
    $greenBrush.Dispose()
    $cutBrush.Dispose()
    $envFill.Dispose()
    $envPath.Dispose()
    $bluePen.Dispose()
    $borderPen.Dispose()
    $glowBrush.Dispose()
    $glowPath.Dispose()
    $bgBrush.Dispose()
    $bgPath.Dispose()
    $g.Dispose()

    return $bmp
}

function Write-MultiSizeIco {
    param(
        [string]$IcoPath,
        [int[]]$Sizes
    )

    $pngBuffers = New-Object System.Collections.ArrayList
    foreach ($sz in $Sizes) {
        $bmp = New-CheckUsBitmap -Size $sz
        $ms = New-Object System.IO.MemoryStream
        $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
        [void]$pngBuffers.Add(@($sz, $ms.ToArray()))
        $ms.Dispose()
        $bmp.Dispose()
    }

    $fs = [System.IO.File]::Open($IcoPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write)
    $bw = New-Object System.IO.BinaryWriter($fs)

    $bw.Write([UInt16]0)
    $bw.Write([UInt16]1)
    $bw.Write([UInt16]$pngBuffers.Count)

    $offset = 6 + (16 * $pngBuffers.Count)
    foreach ($entry in $pngBuffers) {
        $sz = [int]$entry[0]
        $bytes = [byte[]]$entry[1]
        $dim = if ($sz -ge 256) { [byte]0 } else { [byte]$sz }
        $bw.Write($dim)
        $bw.Write($dim)
        $bw.Write([byte]0)
        $bw.Write([byte]0)
        $bw.Write([UInt16]1)
        $bw.Write([UInt16]32)
        $bw.Write([UInt32]$bytes.Length)
        $bw.Write([UInt32]$offset)
        $offset += $bytes.Length
    }

    foreach ($entry in $pngBuffers) {
        $bytes = [byte[]]$entry[1]
        $bw.Write($bytes)
    }

    $bw.Flush()
    $bw.Dispose()
    $fs.Dispose()
}

if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
}

$resolvedOut = (Resolve-Path $OutputDir).Path
$pngPath = Join-Path $resolvedOut 'appicon.png'
$icoPath = Join-Path $resolvedOut 'icon.ico'

$mainBmp = New-CheckUsBitmap -Size 256
$mainBmp.Save($pngPath, [System.Drawing.Imaging.ImageFormat]::Png)
$mainBmp.Dispose()

Write-MultiSizeIco -IcoPath $icoPath -Sizes @(16, 24, 32, 48, 64, 128, 256)

Write-Host "Generated PNG: $pngPath"
Write-Host "Generated ICO: $icoPath"
