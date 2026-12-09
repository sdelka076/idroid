#!/system/bin/sh
# Lists live guest processes: pid, name, CPU ticks, threads (main-thread zombies included).
for p in /proc/[0-9]*; do
  for t in "$p"/task/*; do
    case "$(readlink "$t/exe" 2>/dev/null)" in
      */ikernel*)
        echo "${p#/proc/} $(cat $p/comm) cpu $(cut -d' ' -f14 $p/stat) thr $(ls $p/task | wc -l)"
        break ;;
    esac
  done
done
