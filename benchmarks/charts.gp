# Renders speedup.svg, the chart in README.md and BENCHMARKS.md, from
# results.dat. Run from the repository root with gnuplot 5.4 or newer:
#
#     gnuplot -c benchmarks/charts.gp

data = "benchmarks/results.dat"
names = "'Xeon 6975P-C' 'EPYC 9R45 (Zen 5)' 'EPYC 7R13 (Zen 3)' 'Neoverse V3' 'Apple M3 Max'"
colors = "#2f6fb3 #e8471c #f2a07b #3a8f5c #7a7a7a"

# SVG output is resolution independent; the size only sets the aspect ratio
# and the font-to-plot proportions.
set terminal svg size 960,480 dynamic font "sans-serif,13" background rgb "white"
set output "benchmarks/speedup.svg"

set title "Speed relative to libsodium (higher is better)"
set style data histograms
set style histogram clustered gap 1.5
set style fill solid 1.0 noborder
set grid ytics lc rgb "#d0d0d0" lw 1
set border 3
set tics nomirror out
set xtics scale 0 rotate by -30
set yrange [0:*]
set format y "%g×"
set key outside top center horizontal reverse Left samplen 1.5 spacing 1.2
set arrow 1 from graph 0, first 1 to graph 1, first 1 nohead lc rgb "#303030" dt 2 lw 1.5 front

plot for [i=1:5] data using (column(2*i + 1) / column(2*i)):xtic(1) \
         lc rgb word(colors, i) title word(names, i), \
     keyentry with lines lc rgb "#303030" dt 2 lw 1.5 title "libsodium"
