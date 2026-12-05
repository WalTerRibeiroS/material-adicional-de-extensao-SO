#!/bin/sh
set -e
ROOTFS="$(dirname "$(readlink -f "$0")")/rootfs"
CG=/sys/fs/cgroup/meu-container

# passo 4: entra no cgroup ANTES de criar os namespaces
echo $$ > "$CG/cgroup.procs"

# passo 3: namespaces novos; o resto roda dentro deles
exec unshare --pid --fork --mount --uts --ipc --net /bin/sh -c '
  set -e
  ROOTFS="$1"

  hostname meu-container

  # o novo root precisa ser um ponto de montagem
  mount --bind "$ROOTFS" "$ROOTFS"

  # /proc e um /dev mínimo, ainda pelo caminho do host
  mount -t proc proc "$ROOTFS/proc"
  mount -t tmpfs -o mode=755 tmpfs "$ROOTFS/dev"
  mknod -m 666 "$ROOTFS/dev/null"    c 1 3
  mknod -m 666 "$ROOTFS/dev/zero"    c 1 5
  mknod -m 666 "$ROOTFS/dev/urandom" c 1 9

  # passo 5: troca o root
  mkdir -p "$ROOTFS/oldroot"
  cd "$ROOTFS"
  pivot_root . oldroot
  cd /

  # agora só existe o Alpine: desmonta o root antigo e abre o shell
  export PATH=/bin:/sbin:/usr/bin:/usr/sbin
  exec /bin/sh -c "umount -l /oldroot; rmdir /oldroot; exec /usr/local/bin/seccomp-exec /bin/sh"
' sh "$ROOTFS"