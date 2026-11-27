<script setup>
const props = defineProps({
  page: {
    type: Number,
    default: 1
  },
  pageSize: {
    type: Number,
    default: 25
  },
  total: {
    type: Number,
    default: 0
  },
  loading: {
    type: Boolean,
    default: false
  },
  pageSizes: {
    type: Array,
    default: () => [10, 25, 50, 100]
  },
  disabled: {
    type: Boolean,
    default: false
  }
})

const emit = defineEmits(['update:page', 'update:pageSize', 'change'])

function handleCurrentChange(page) {
  emit('update:page', page)
  emit('change', page, props.pageSize)
}

function handleSizeChange(size) {
  // 切换每页条数后回到第一页，避免页码越界
  emit('update:pageSize', size)
  emit('update:page', 1)
  emit('change', 1, size)
}
</script>

<template>
  <!-- 通用页码分页组件：总数 + 页码 + 每页条数 + 跳页 -->
  <div class="pagination-bar">
    <el-pagination
      :current-page="page"
      :page-size="pageSize"
      :page-sizes="pageSizes"
      :total="total"
      :disabled="loading || disabled"
      layout="total, prev, pager, next, sizes, jumper"
      background
      @current-change="handleCurrentChange"
      @size-change="handleSizeChange"
    />
  </div>
</template>
