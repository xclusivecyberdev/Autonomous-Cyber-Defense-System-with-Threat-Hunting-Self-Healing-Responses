"""
Kafka Stream Handler
Manages Kafka producers and consumers for real-time event streaming
"""

import asyncio
import json
from typing import Any, Callable, Dict, Optional

from kafka import KafkaProducer, KafkaConsumer
from kafka.errors import KafkaError
from loguru import logger


class KafkaStreamHandler:
    """Kafka-based stream handler for ACDS events"""

    def __init__(self, config):
        """
        Initialize Kafka handler

        Args:
            config: ACDS configuration
        """
        self.config = config
        self.kafka_config = config.streaming.kafka
        self.bootstrap_servers = self.kafka_config.get("bootstrap_servers", ["localhost:9092"])
        self.topics = self.kafka_config.get("topics", {})

        self.producer = None
        self.consumers = {}
        self.running = False

    async def initialize(self):
        """Initialize Kafka producer"""
        try:
            self.producer = KafkaProducer(
                bootstrap_servers=self.bootstrap_servers,
                value_serializer=lambda v: json.dumps(v).encode("utf-8"),
                key_serializer=lambda k: k.encode("utf-8") if k else None,
                acks='all',
                retries=3,
                max_in_flight_requests_per_connection=5,
            )
            logger.success(f"Kafka producer initialized: {self.bootstrap_servers}")
        except Exception as e:
            logger.error(f"Failed to initialize Kafka producer: {e}")
            raise

    async def publish(self, topic: str, event: Dict[str, Any], key: Optional[str] = None):
        """
        Publish event to Kafka topic

        Args:
            topic: Topic name
            event: Event dictionary
            key: Optional partition key
        """
        if not self.producer:
            logger.warning("Kafka producer not initialized")
            return

        try:
            future = self.producer.send(topic, value=event, key=key)
            # Wait for send to complete (async)
            future.get(timeout=10)

        except KafkaError as e:
            logger.error(f"Failed to publish to {topic}: {e}")
        except Exception as e:
            logger.error(f"Unexpected error publishing to {topic}: {e}")

    async def subscribe(
        self,
        topic: str,
        callback: Callable,
        consumer_group: Optional[str] = None
    ):
        """
        Subscribe to Kafka topic with callback

        Args:
            topic: Topic name
            callback: Async callback function
            consumer_group: Optional consumer group name
        """
        group = consumer_group or self.kafka_config.get("consumer_group", "acds-consumers")

        try:
            consumer = KafkaConsumer(
                topic,
                bootstrap_servers=self.bootstrap_servers,
                group_id=group,
                value_deserializer=lambda m: json.loads(m.decode("utf-8")),
                auto_offset_reset=self.kafka_config.get("auto_offset_reset", "latest"),
                enable_auto_commit=True,
            )

            self.consumers[topic] = consumer
            logger.info(f"Subscribed to Kafka topic: {topic}")

            # Start consumer loop
            asyncio.create_task(self._consume_loop(consumer, callback))

        except Exception as e:
            logger.error(f"Failed to subscribe to {topic}: {e}")

    async def _consume_loop(self, consumer: KafkaConsumer, callback: Callable):
        """
        Consume messages from Kafka

        Args:
            consumer: Kafka consumer
            callback: Callback function
        """
        self.running = True

        try:
            while self.running:
                # Poll for messages (non-blocking with timeout)
                messages = consumer.poll(timeout_ms=1000, max_records=100)

                for topic_partition, records in messages.items():
                    for record in records:
                        try:
                            await callback(record.value)
                        except Exception as e:
                            logger.error(f"Error in consumer callback: {e}")

                await asyncio.sleep(0.1)  # Yield to other tasks

        except Exception as e:
            logger.error(f"Consumer loop error: {e}")
        finally:
            consumer.close()

    async def stop(self):
        """Stop Kafka handler"""
        logger.info("Stopping Kafka handler...")
        self.running = False

        # Close consumers
        for topic, consumer in self.consumers.items():
            try:
                consumer.close()
            except Exception as e:
                logger.error(f"Error closing consumer for {topic}: {e}")

        # Close producer
        if self.producer:
            try:
                self.producer.flush()
                self.producer.close()
            except Exception as e:
                logger.error(f"Error closing producer: {e}")

        logger.success("Kafka handler stopped")


class RedisStreamHandler:
    """Redis Streams-based handler (alternative to Kafka)"""

    def __init__(self, config):
        """
        Initialize Redis stream handler

        Args:
            config: ACDS configuration
        """
        self.config = config
        self.redis_config = config.streaming.redis
        self.client = None
        self.running = False

    async def initialize(self):
        """Initialize Redis client"""
        try:
            import redis.asyncio as aioredis

            self.client = await aioredis.from_url(
                f"redis://{self.redis_config['host']}:{self.redis_config['port']}/{self.redis_config['db']}"
            )
            logger.success("Redis stream handler initialized")

        except ImportError:
            logger.error("redis package not installed")
            raise
        except Exception as e:
            logger.error(f"Failed to initialize Redis: {e}")
            raise

    async def publish(self, topic: str, event: Dict[str, Any], key: Optional[str] = None):
        """
        Publish event to Redis stream

        Args:
            topic: Stream key
            event: Event dictionary
            key: Optional message ID
        """
        if not self.client:
            logger.warning("Redis client not initialized")
            return

        try:
            # Convert event to flat dict for Redis
            flattened = {k: json.dumps(v) if isinstance(v, (dict, list)) else str(v)
                        for k, v in event.items()}

            await self.client.xadd(topic, flattened)

        except Exception as e:
            logger.error(f"Failed to publish to Redis stream {topic}: {e}")

    async def subscribe(
        self,
        topic: str,
        callback: Callable,
        consumer_group: Optional[str] = None
    ):
        """
        Subscribe to Redis stream

        Args:
            topic: Stream key
            callback: Async callback function
            consumer_group: Consumer group name
        """
        group = consumer_group or "acds-group"

        try:
            # Create consumer group if it doesn't exist
            try:
                await self.client.xgroup_create(topic, group, id='0', mkstream=True)
            except:
                pass  # Group already exists

            logger.info(f"Subscribed to Redis stream: {topic}")

            # Start consumer loop
            asyncio.create_task(self._consume_loop(topic, group, callback))

        except Exception as e:
            logger.error(f"Failed to subscribe to Redis stream {topic}: {e}")

    async def _consume_loop(self, stream: str, group: str, callback: Callable):
        """
        Consume messages from Redis stream

        Args:
            stream: Stream key
            group: Consumer group
            callback: Callback function
        """
        self.running = True
        consumer_name = "acds-consumer-1"

        try:
            while self.running:
                # Read from stream
                messages = await self.client.xreadgroup(
                    group, consumer_name, {stream: '>'}, count=10, block=1000
                )

                for stream_key, msg_list in messages:
                    for msg_id, data in msg_list:
                        try:
                            # Deserialize data
                            event = {}
                            for k, v in data.items():
                                try:
                                    event[k.decode()] = json.loads(v.decode())
                                except:
                                    event[k.decode()] = v.decode()

                            await callback(event)

                            # Acknowledge message
                            await self.client.xack(stream, group, msg_id)

                        except Exception as e:
                            logger.error(f"Error processing Redis message: {e}")

                await asyncio.sleep(0.1)

        except Exception as e:
            logger.error(f"Redis consumer loop error: {e}")

    async def stop(self):
        """Stop Redis handler"""
        logger.info("Stopping Redis handler...")
        self.running = False

        if self.client:
            await self.client.close()

        logger.success("Redis handler stopped")
