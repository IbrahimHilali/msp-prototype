#!/usr/bin/env bash
# Run the ROS 2 bridge tests against real ROS 2 distributions in Docker.
#
#   bash scripts/ros2-integration.sh                 # jazzy and humble, ROS 2 tests only
#   ROS_DISTROS=jazzy bash scripts/ros2-integration.sh
#   ROS2_FULL=1 bash scripts/ros2-integration.sh     # the whole Python suite inside each image
#   ROS2_REPEAT=5 bash scripts/ros2-integration.sh   # repeat to catch discovery flakiness
#
# Without Docker, source a ROS 2 setup.bash and run
#   PYTHONPATH=src:tests:$PYTHONPATH python3 -m unittest tests/test_ros2_real.py -v
# tests/test_ros2_real.py is skipped wherever rclpy is not importable.
set -euo pipefail
cd "$(dirname "$0")/.."

distros=${ROS_DISTROS:-"jazzy humble"}
repeat=${ROS2_REPEAT:-1}
if [[ ${ROS2_FULL:-0} == 1 ]]; then
  tests="discover -s tests"
else
  tests="tests/test_ros2_real.py tests/test_ros2_bridge.py"
fi

command -v docker >/dev/null || { echo "docker is required" >&2; exit 2; }

for distro in $distros; do
  image="ros:${distro}-ros-base"
  docker image inspect "$image" >/dev/null 2>&1 || docker pull -q "$image"
  echo "== ROS 2 ${distro} (${image}) =="
  # Host networking keeps DDS on loopback; tests pick a random ROS_DOMAIN_ID and
  # restrict discovery to localhost. The repository is mounted read-only.
  docker run --rm --network host -v "$PWD:/src:ro" -w /src \
    -e PYTHONDONTWRITEBYTECODE=1 "$image" bash -c "
      source /opt/ros/${distro}/setup.bash  # not nounset-safe, so strict mode comes after
      set -euo pipefail
      python3 -c 'import rclpy, std_msgs.msg'
      for i in \$(seq 1 ${repeat}); do
        PYTHONPATH=src:tests:\${PYTHONPATH:-} python3 -m unittest ${tests} -v 2>&1 | tail -n 40
        test \${PIPESTATUS[0]} -eq 0
      done
      grep -q 'skipped' <(PYTHONPATH=src:tests:\${PYTHONPATH:-} python3 -m unittest tests/test_ros2_real.py -v 2>&1) \
        && { echo 'real ROS 2 tests were skipped' >&2; exit 1; } || true
    "
done
echo "ROS 2 integration tests passed on: ${distros}"
